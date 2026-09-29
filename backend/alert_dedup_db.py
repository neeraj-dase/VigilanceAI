"""
alert_dedup_db.py - Step 8 database logic.

ingest_alert() replaces the body of POST /alerts/save:
  * exact same alert id           -> "Alert already exists" (unchanged behaviour)
  * same (rule, agent, src_ip)
    within DEDUP_WINDOW_S         -> merged into the existing row (occurrences+1);
                                     NO new row and NO new Gemini call - the
                                     existing classification is reused
  * otherwise                     -> new row + queued for classification, and
                                     (if it has a source IP) attached to an incident
Known limit: two requests for the same brand-new key arriving in the same
millisecond can both insert (a duplicate row, harmless).
"""
from datetime import datetime, timedelta, timezone

from database import AlertRecord, IncidentRecord, ClassificationRecord, ClassificationQueue
from alert_dedup import (
    DEDUP_WINDOW_S, INCIDENT_WINDOW_S,
    extract_src_ip, make_dedup_key, parse_alert_time,
)


def _d(x):
    return x if isinstance(x, dict) else {}


def _now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(dt):
    return (dt.isoformat() + "Z") if dt else None


def _level(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def find_duplicate(db, key, ts):
    lo = ts - timedelta(seconds=DEDUP_WINDOW_S)
    hi = ts + timedelta(seconds=DEDUP_WINDOW_S)
    return (
        db.query(AlertRecord)
        .filter(AlertRecord.dedup_key == key,
                AlertRecord.last_seen >= lo,
                AlertRecord.first_seen <= hi)
        .order_by(AlertRecord.last_seen.desc())
        .with_for_update()
        .first()
    )


def merge_duplicate(db, dup, ts):
    dup.occurrences = (dup.occurrences or 1) + 1
    dup.first_seen = min(dup.first_seen, ts) if dup.first_seen else ts
    dup.last_seen = max(dup.last_seen, ts) if dup.last_seen else ts
    if dup.incident_id:
        inc = db.query(IncidentRecord).filter(IncidentRecord.id == dup.incident_id).first()
        if inc:
            inc.event_count = (inc.event_count or 0) + 1
            inc.last_seen = max(inc.last_seen, ts) if inc.last_seen else ts
    db.commit()
    return dup.occurrences


def assign_incident(db, record, ts):
    window = timedelta(seconds=INCIDENT_WINDOW_S)
    inc = (
        db.query(IncidentRecord)
        .filter(IncidentRecord.src_ip == record.src_ip,
                IncidentRecord.last_seen >= ts - window)
        .order_by(IncidentRecord.last_seen.desc())
        .with_for_update()
        .first()
    )
    if inc is None:
        inc = IncidentRecord(
            src_ip=record.src_ip, first_seen=ts, last_seen=ts,
            event_count=0, alert_count=0, max_rule_level=0,
            rule_ids=[], agent_names=[],
        )
        db.add(inc)
        db.flush()
    inc.first_seen = min(inc.first_seen, ts) if inc.first_seen else ts
    inc.last_seen = max(inc.last_seen, ts) if inc.last_seen else ts
    inc.event_count = (inc.event_count or 0) + 1
    inc.alert_count = (inc.alert_count or 0) + 1
    inc.max_rule_level = max(inc.max_rule_level or 0, _level(record.rule_level))
    inc.rule_ids = sorted(set(inc.rule_ids or []) | {str(record.rule_id or "")})
    inc.agent_names = sorted(set(inc.agent_names or []) | {str(record.agent_name or "")})
    record.incident_id = inc.id
    return inc


def ingest_alert(db, alert: dict) -> dict:
    existing = db.query(AlertRecord).filter(AlertRecord.id == alert.get("id")).first()
    if existing:
        return {"success": True, "message": "Alert already exists", "id": existing.id,
                "deduplicated": False, "count": existing.occurrences or 1,
                "incident_id": existing.incident_id}

    ts = parse_alert_time(alert.get("timestamp")) or _now_utc()
    src_ip = extract_src_ip(alert)
    key = make_dedup_key(alert)

    dup = find_duplicate(db, key, ts)
    if dup is not None:
        count = merge_duplicate(db, dup, ts)
        return {"success": True, "message": "Duplicate merged into existing alert",
                "id": dup.id, "deduplicated": True, "count": count,
                "incident_id": dup.incident_id}

    rule = _d(alert.get("rule"))
    agent = _d(alert.get("agent"))
    record = AlertRecord(
        id=alert.get("id", ""),
        timestamp=alert.get("timestamp", ""),
        rule_id=str(rule.get("id", "")),
        rule_level=rule.get("level", 0),
        description=rule.get("description", ""),
        agent_name=agent.get("name", ""),
        agent_ip=agent.get("ip", ""),
        severity=alert.get("severity", "UNKNOWN"),
        raw_data=alert,
        src_ip=src_ip, dedup_key=key, occurrences=1, first_seen=ts, last_seen=ts,
    )
    db.add(record)
    db.flush()
    if src_ip:
        assign_incident(db, record, ts)
    # Queued for classification (worker drains it at the Gemini rate limit).
    # Repeats never reach this line, so they cost no Gemini calls.
    db.add(ClassificationQueue(alert_id=record.id))
    db.commit()
    return {"success": True, "message": "Alert saved", "id": record.id,
            "deduplicated": False, "count": 1, "incident_id": record.incident_id}


# ---------------- read side (used by GET /incidents) ----------------

def _summary(inc):
    dur = None
    if inc.first_seen and inc.last_seen:
        dur = int((inc.last_seen - inc.first_seen).total_seconds())
    return {
        "id": inc.id, "src_ip": inc.src_ip,
        "first_seen": _iso(inc.first_seen), "last_seen": _iso(inc.last_seen),
        "duration_s": dur,
        "event_count": inc.event_count, "alert_count": inc.alert_count,
        "max_rule_level": inc.max_rule_level,
        "rule_ids": inc.rule_ids or [], "agent_names": inc.agent_names or [],
    }


def list_incidents(db, min_events: int = 1, limit: int = 50):
    rows = (
        db.query(IncidentRecord)
        .filter(IncidentRecord.event_count >= min_events)
        .order_by(IncidentRecord.last_seen.desc())
        .limit(limit).all()
    )
    return [_summary(r) for r in rows]


def get_incident(db, incident_id: int):
    inc = db.query(IncidentRecord).filter(IncidentRecord.id == incident_id).first()
    if inc is None:
        return None
    alerts = (
        db.query(AlertRecord)
        .filter(AlertRecord.incident_id == incident_id)
        .order_by(AlertRecord.first_seen.asc())
        .all()
    )
    latest_cls = {}
    ids = [a.id for a in alerts]
    if ids:
        rows = (
            db.query(ClassificationRecord)
            .filter(ClassificationRecord.alert_id.in_(ids))
            .order_by(ClassificationRecord.classified_at.asc())
            .all()
        )
        for c in rows:
            latest_cls[c.alert_id] = c
    out = _summary(inc)
    out["timeline"] = [{
        "alert_id": a.id, "rule_id": a.rule_id, "description": a.description,
        "agent_name": a.agent_name, "rule_level": a.rule_level,
        "count": a.occurrences or 1,
        "first_seen": _iso(a.first_seen), "last_seen": _iso(a.last_seen),
        "severity": a.severity,
        "verdict": getattr(latest_cls.get(a.id), "verdict", None),
        "confidence": getattr(latest_cls.get(a.id), "confidence", None),
    } for a in alerts]
    return out
