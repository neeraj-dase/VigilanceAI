#!/usr/bin/env bash
# =============================================================================
# VigilanceAI - Step 8 installer: dedup + incident grouping (offline, no Gemini)
# Run from the REPO ROOT inside your venv:   bash install_step8.sh
# It backs up database.py and main.py first, writes 5 new files, patches
# main.py, and runs the offline tests. It does NOT touch your database - you
# run the migration yourself (instructions printed at the end).
# =============================================================================
set -euo pipefail

[ -f backend/main.py ] && [ -f backend/database.py ] || {
  echo "ERROR: run this from the repo root (the folder that contains backend/)"; exit 1; }

BK=".step8_backup_$(date +%s)"
mkdir -p "$BK"
cp backend/database.py backend/main.py "$BK"/
echo "[1/5] backups saved in $BK/"

# -----------------------------------------------------------------------------
# backend/database.py  (full replacement: adds columns to alerts + incidents table)
# -----------------------------------------------------------------------------
cat > backend/database.py << '__DATABASE_PY__'
from sqlalchemy import create_engine, Column, String, Integer, Text, DateTime, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
import os

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL is not set. Export it before starting, e.g. "
        "export DATABASE_URL='postgresql://user:password@localhost:5432/dbname'"
    )

engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_recycle=1800)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- Tables ---

class AlertRecord(Base):
    __tablename__ = "alerts"
    id          = Column(String, primary_key=True)
    timestamp   = Column(String)
    rule_id     = Column(String)
    rule_level  = Column(Integer)
    description = Column(String)
    agent_name  = Column(String)
    agent_ip    = Column(String)
    severity    = Column(String)          # filled after classification
    raw_data    = Column(JSON)            # full original alert JSON
    created_at  = Column(DateTime, default=datetime.utcnow)

    # --- Step 8: dedup + incident grouping ---
    src_ip      = Column(String, nullable=True, index=True)
    dedup_key   = Column(String, nullable=True, index=True)
    occurrences = Column(Integer, nullable=False, default=1, server_default="1")
    first_seen  = Column(DateTime, nullable=True)   # naive UTC
    last_seen   = Column(DateTime, nullable=True)   # naive UTC
    incident_id = Column(Integer, nullable=True, index=True)

class ClassificationRecord(Base):
    __tablename__ = "classifications"
    id             = Column(Integer, primary_key=True, autoincrement=True)
    alert_id       = Column(String)
    severity       = Column(String)
    reasoning      = Column(Text)
    mitre_tactics  = Column(Text)
    recommended_actions = Column(Text)
    verdict        = Column(String, nullable=True)
    confidence     = Column(String, nullable=True)
    classified_at  = Column(DateTime, default=datetime.utcnow)

class ClassificationQueue(Base):
    __tablename__ = "classification_queue"
    id           = Column(Integer, primary_key=True, autoincrement=True)
    alert_id     = Column(String, nullable=False)
    status       = Column(String, default="pending")  # pending | processing | done | failed
    attempts     = Column(Integer, default=0)
    enqueued_at  = Column(DateTime, default=datetime.utcnow)
    updated_at   = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    error        = Column(Text, nullable=True)

class ReportRecord(Base):
    __tablename__ = "reports"
    id           = Column(Integer, primary_key=True, autoincrement=True)
    alert_id     = Column(String)
    severity     = Column(String)
    agent_name   = Column(String)
    report_text  = Column(Text)
    created_at   = Column(DateTime, default=datetime.utcnow)

class IncidentRecord(Base):
    """Step 8: alerts from the same source IP within INCIDENT_WINDOW_S."""
    __tablename__ = "incidents"
    id             = Column(Integer, primary_key=True, autoincrement=True)
    src_ip         = Column(String, nullable=False, index=True)
    first_seen     = Column(DateTime)
    last_seen      = Column(DateTime)
    event_count    = Column(Integer, default=0)    # total raw alerts ("N attempts")
    alert_count    = Column(Integer, default=0)    # distinct alert rows
    max_rule_level = Column(Integer, default=0)
    rule_ids       = Column(JSON)                  # list[str]
    agent_names    = Column(JSON)                  # list[str]
    created_at     = Column(DateTime, default=datetime.utcnow)

def init_db():
    Base.metadata.create_all(bind=engine)
    print("✅ All tables created successfully.")

if __name__ == "__main__":
    init_db()
__DATABASE_PY__

# -----------------------------------------------------------------------------
# backend/alert_dedup.py  (pure logic, no DB imports)
# -----------------------------------------------------------------------------
cat > backend/alert_dedup.py << '__ALERT_DEDUP_PY__'
"""
alert_dedup.py - Step 8 pure logic (NO database imports, unit-testable offline).

Dedup key = (rule_id, agent, src_ip) within a sliding DEDUP_WINDOW_S window.
Alerts with no source IP (e.g. rootcheck) also key on a discriminator such as
data.title / syscheck.path, so two different files never merge into one row.
"""
import hashlib
import ipaddress
import os
import re
from datetime import datetime, timezone

DEDUP_WINDOW_S = int(os.getenv("DEDUP_WINDOW_S", "300"))          # 5 minutes
INCIDENT_WINDOW_S = int(os.getenv("INCIDENT_WINDOW_S", "1800"))   # 30 minutes

_SRC_KEYS = ("srcip", "src_ip", "srcIp", "source_ip", "sourceIp")
_SRC_IN_LOG = re.compile(
    r"(?:\bfrom\s+|\bSRC=|\bsrc(?:ip)?[=:\s]+)((?:\d{1,3}\.){3}\d{1,3})",
    re.IGNORECASE,
)


def _d(x):
    return x if isinstance(x, dict) else {}


def _valid_ip(value):
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def extract_src_ip(alert: dict):
    """Source IP from data.srcip (and common variants), Windows eventdata,
    then a regex over full_log. Returns None when the alert has no source IP."""
    data = _d(alert.get("data"))
    candidates = [data.get(k) for k in _SRC_KEYS]
    candidates.append(_d(_d(data.get("win")).get("eventdata")).get("ipAddress"))
    for c in candidates:
        ip = _valid_ip(c)
        if ip:
            return ip
    m = _SRC_IN_LOG.search(str(alert.get("full_log") or ""))
    return _valid_ip(m.group(1)) if m else None


def _discriminator(alert: dict) -> str:
    data = _d(alert.get("data"))
    for k in ("title", "file", "path"):
        v = data.get(k)
        if v:
            return str(v)
    sc = _d(alert.get("syscheck"))
    if sc.get("path"):
        return str(sc["path"])
    return ""


def make_dedup_key(alert: dict) -> str:
    rule_id = str(_d(alert.get("rule")).get("id", ""))
    agent = _d(alert.get("agent"))
    agent_id = str(agent.get("id") or agent.get("name") or "")
    src = extract_src_ip(alert)
    disc = "" if src else _discriminator(alert)
    raw = "|".join([rule_id, agent_id, src or "", disc])
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def parse_alert_time(ts):
    """Wazuh timestamp ('2026-08-30T13:22:14.433+0000') -> naive UTC datetime,
    or None if it can't be parsed."""
    if not ts:
        return None
    s = str(ts).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(s, fmt).astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            pass
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        return None


def within_window(a, b, seconds: int) -> bool:
    return abs((a - b).total_seconds()) <= seconds
__ALERT_DEDUP_PY__

# -----------------------------------------------------------------------------
# backend/alert_dedup_db.py  (DB glue: ingest, merge, incidents)
# -----------------------------------------------------------------------------
cat > backend/alert_dedup_db.py << '__ALERT_DEDUP_DB_PY__'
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
__ALERT_DEDUP_DB_PY__

# -----------------------------------------------------------------------------
# backend/migrate_step8.py  (run once against the real DB; safe to re-run)
# -----------------------------------------------------------------------------
cat > backend/migrate_step8.py << '__MIGRATE_PY__'
"""
Step 8 migration. Run from backend/ with DATABASE_URL set. Safe to re-run.
  - adds the new columns/indexes to alerts (create_all can't alter tables)
  - creates the incidents table
  - backfills src_ip / dedup_key / first_seen / last_seen for existing alerts
    (old alerts are NOT merged or grouped; only new alerts are)
"""
from datetime import datetime, timezone

from sqlalchemy import text

from database import engine, Base, SessionLocal, AlertRecord
from alert_dedup import extract_src_ip, make_dedup_key, parse_alert_time

DDL = [
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS src_ip VARCHAR",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS dedup_key VARCHAR",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS occurrences INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS first_seen TIMESTAMP",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS last_seen TIMESTAMP",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_id INTEGER",
    "CREATE INDEX IF NOT EXISTS ix_alerts_src_ip ON alerts (src_ip)",
    "CREATE INDEX IF NOT EXISTS ix_alerts_dedup_key ON alerts (dedup_key)",
    "CREATE INDEX IF NOT EXISTS ix_alerts_incident_id ON alerts (incident_id)",
]


def main():
    print(f"Database dialect: {engine.dialect.name}")
    with engine.begin() as conn:
        for stmt in DDL:
            conn.execute(text(stmt))
    print("Columns and indexes OK")
    Base.metadata.create_all(bind=engine)
    print("incidents table OK")

    db = SessionLocal()
    total = 0
    try:
        while True:
            rows = db.query(AlertRecord).filter(AlertRecord.dedup_key.is_(None)).limit(500).all()
            if not rows:
                break
            for r in rows:
                alert = r.raw_data if isinstance(r.raw_data, dict) else {}
                if not alert:
                    alert = {"rule": {"id": r.rule_id}, "agent": {"name": r.agent_name}}
                r.src_ip = extract_src_ip(alert)
                r.dedup_key = make_dedup_key(alert)
                ts = (parse_alert_time(r.timestamp) or r.created_at
                      or datetime.now(timezone.utc).replace(tzinfo=None))
                r.first_seen = ts
                r.last_seen = ts
            db.commit()
            total += len(rows)
            print(f"  backfilled {total} existing alert rows...")
    finally:
        db.close()
    print(f"Done. Backfilled {total} rows.")


if __name__ == "__main__":
    main()
__MIGRATE_PY__

# -----------------------------------------------------------------------------
# backend/test_alert_dedup.py  (offline: pure tests + in-memory SQLite tests)
# -----------------------------------------------------------------------------
cat > backend/test_alert_dedup.py << '__TEST_PY__'
import os
import sys

# Tests must NEVER touch the real Postgres database.
os.environ["DATABASE_URL"] = "sqlite://"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from datetime import datetime, timedelta

import pytest

from alert_dedup import extract_src_ip, make_dedup_key, parse_alert_time, within_window
from database import Base, engine, SessionLocal, AlertRecord, IncidentRecord, ClassificationQueue
from alert_dedup_db import ingest_alert, list_incidents, get_incident

BASE = datetime(2026, 9, 24, 12, 0, 0)


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+0000")


def mk(aid, when, rule="5710", src="203.0.113.9", agent_id="002", level=5, title=None):
    data = {}
    if src:
        data["srcip"] = src
    if title:
        data["title"] = title
    return {
        "id": aid, "timestamp": stamp(when),
        "rule": {"id": rule, "level": level, "description": f"rule {rule}"},
        "agent": {"id": agent_id, "name": "kali", "ip": "192.168.80.129"},
        "data": data, "full_log": f"sample {aid}",
    }


@pytest.fixture()
def db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    s = SessionLocal()
    yield s
    s.close()


# ---------------- pure logic ----------------

def test_src_ip_from_data_field():
    assert extract_src_ip({"data": {"srcip": "203.0.113.9"}}) == "203.0.113.9"


def test_src_ip_falls_back_to_full_log():
    a = {"data": {}, "full_log": "Failed password for root from 198.51.100.7 port 4242 ssh2"}
    assert extract_src_ip(a) == "198.51.100.7"


def test_no_src_ip_for_rootcheck_alert():
    a = {"rule": {"id": "521"}, "location": "rootcheck",
         "data": {"title": "Anomaly detected in file '/root/.cache/doc'."}}
    assert extract_src_ip(a) is None


@pytest.mark.parametrize("bad", ["-", "not-an-ip", "999.1.1.1", ""])
def test_invalid_src_ip_ignored(bad):
    assert extract_src_ip({"data": {"srcip": bad}}) is None


def test_key_ignores_id_time_and_log_text():
    a = mk("a", BASE)
    b = mk("b", BASE + timedelta(seconds=30))
    b["full_log"] = "some other text entirely"
    assert make_dedup_key(a) == make_dedup_key(b)


def test_key_differs_by_src_rule_and_agent():
    base = make_dedup_key(mk("a", BASE))
    assert base != make_dedup_key(mk("a", BASE, src="198.51.100.1"))
    assert base != make_dedup_key(mk("a", BASE, rule="5712"))
    assert base != make_dedup_key(mk("a", BASE, agent_id="003"))


def test_key_without_src_uses_title():
    t1 = mk("a", BASE, rule="521", src=None, title="Anomaly in /root/.cache/doc")
    t2 = mk("b", BASE, rule="521", src=None, title="Anomaly in /root/.cache/doc")
    t3 = mk("c", BASE, rule="521", src=None, title="Anomaly in /tmp/other")
    assert make_dedup_key(t1) == make_dedup_key(t2)
    assert make_dedup_key(t1) != make_dedup_key(t3)


def test_parse_time_utc():
    assert parse_alert_time("2026-08-30T13:22:14.433+0000") == datetime(2026, 8, 30, 13, 22, 14, 433000)


def test_parse_time_offset_converted_to_utc():
    assert parse_alert_time("2026-09-24T12:00:00.000+0530") == datetime(2026, 9, 24, 6, 30, 0)


def test_parse_time_garbage():
    assert parse_alert_time("yesterday") is None
    assert parse_alert_time(None) is None


def test_window_boundary():
    assert within_window(BASE, BASE + timedelta(seconds=300), 300)
    assert not within_window(BASE, BASE + timedelta(seconds=301), 300)


# ---------------- database logic (in-memory SQLite) ----------------

def test_hydra_burst_is_one_row_one_incident_one_queue_item(db):
    last = None
    for i in range(50):
        last = ingest_alert(db, mk(f"h{i}", BASE + timedelta(seconds=i)))
    assert last["deduplicated"] is True and last["count"] == 50
    assert db.query(AlertRecord).count() == 1
    a = db.query(AlertRecord).one()
    assert a.occurrences == 50
    assert db.query(ClassificationQueue).count() == 1     # one Gemini call, not 50
    inc = db.query(IncidentRecord).one()
    assert inc.event_count == 50 and inc.alert_count == 1
    assert a.incident_id == inc.id


def test_nmap_then_hydra_same_ip_is_one_incident(db):
    for i in range(3):
        ingest_alert(db, mk(f"p{i}", BASE + timedelta(seconds=i), rule="5710"))
    for i in range(2):
        ingest_alert(db, mk(f"q{i}", BASE + timedelta(seconds=60 + i), rule="5712"))
    assert db.query(AlertRecord).count() == 2
    inc = db.query(IncidentRecord).one()
    assert inc.event_count == 5 and inc.alert_count == 2
    assert inc.rule_ids == ["5710", "5712"]


def test_gap_over_dedup_window_creates_new_row_same_incident(db):
    ingest_alert(db, mk("a", BASE))
    ingest_alert(db, mk("b", BASE + timedelta(minutes=10)))
    assert db.query(AlertRecord).count() == 2
    assert db.query(ClassificationQueue).count() == 2
    inc = db.query(IncidentRecord).one()
    assert inc.alert_count == 2 and inc.event_count == 2


def test_gap_over_incident_window_creates_new_incident(db):
    ingest_alert(db, mk("a", BASE))
    ingest_alert(db, mk("b", BASE + timedelta(minutes=40)))
    assert db.query(IncidentRecord).count() == 2


def test_exact_boundary_merges_and_one_second_over_does_not(db):
    ingest_alert(db, mk("a", BASE))
    r1 = ingest_alert(db, mk("b", BASE + timedelta(seconds=300)))
    assert r1["deduplicated"] is True
    ingest_alert(db, mk("c", BASE + timedelta(seconds=300 + 301)))   # 301s after last_seen
    assert db.query(AlertRecord).count() == 2


def test_rootcheck_alerts_dedup_by_title_and_make_no_incident(db):
    t = "Anomaly detected in file '/root/.cache/doc'."
    ingest_alert(db, mk("r1", BASE, rule="521", src=None, title=t))
    ingest_alert(db, mk("r2", BASE + timedelta(seconds=10), rule="521", src=None, title=t))
    ingest_alert(db, mk("r3", BASE + timedelta(seconds=20), rule="521", src=None, title="Anomaly in /tmp/x"))
    assert db.query(AlertRecord).count() == 2
    assert db.query(IncidentRecord).count() == 0
    assert db.query(AlertRecord).filter(AlertRecord.occurrences == 2).count() == 1


def test_same_alert_id_twice_is_not_double_counted(db):
    ingest_alert(db, mk("dup", BASE))
    r = ingest_alert(db, mk("dup", BASE))
    assert r["message"] == "Alert already exists"
    assert db.query(AlertRecord).one().occurrences == 1


def test_incident_timeline_and_filters(db):
    ingest_alert(db, mk("n1", BASE, rule="5710"))
    ingest_alert(db, mk("n2", BASE + timedelta(seconds=1), rule="5710"))
    ingest_alert(db, mk("s1", BASE + timedelta(seconds=60), rule="5712"))
    ingest_alert(db, mk("x1", BASE, rule="5710", src="198.51.100.1"))
    big = list_incidents(db, min_events=2)
    assert len(big) == 1 and big[0]["src_ip"] == "203.0.113.9" and big[0]["event_count"] == 3
    inc = get_incident(db, big[0]["id"])
    assert [t["rule_id"] for t in inc["timeline"]] == ["5710", "5712"]
    assert [t["count"] for t in inc["timeline"]] == [2, 1]
    assert get_incident(db, 99999) is None
__TEST_PY__

echo "[2/5] wrote database.py, alert_dedup.py, alert_dedup_db.py, migrate_step8.py, test_alert_dedup.py"

# -----------------------------------------------------------------------------
# Patch backend/main.py: replace the /alerts/save handler, add /incidents routes
# -----------------------------------------------------------------------------
python3 - << '__PATCH_MAIN__'
import re, sys

p = "backend/main.py"
s = open(p).read()
if "ingest_alert" in s:
    print("main.py already patched - skipping")
    sys.exit(0)

pat = re.compile(
    r'@app\.post\("/alerts/save"\)\ndef save_alert\(.*?'
    r'return \{"success": True, "message": "Alert saved", "id": record\.id\}\n',
    re.S,
)
if len(pat.findall(s)) != 1:
    print("ERROR: could not find the save_alert block exactly once - main.py NOT changed")
    sys.exit(1)

new = '''from alert_dedup_db import ingest_alert, list_incidents, get_incident
from fastapi import HTTPException as _HTTPException


@app.post("/alerts/save")
def save_alert(alert: dict, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    # Step 8: exact-id check, dedup on (rule, agent, src_ip) within 5 minutes,
    # incident grouping by source IP, and queueing for classification all live
    # in alert_dedup_db.ingest_alert. Repeats are merged into the existing row
    # (occurrences + 1) and never queued again, so they cost no Gemini calls.
    result = ingest_alert(db, alert)
    logger.info(f"Alert ingest: id={result['id']} deduplicated={result['deduplicated']} "
                f"count={result['count']} incident={result['incident_id']}")
    return result


@app.get("/incidents")
def incidents_list(min_events: int = 1, limit: int = 50, db: Session = Depends(get_db)):
    return {"incidents": list_incidents(db, min_events=min_events, limit=limit)}


@app.get("/incidents/{incident_id}")
def incidents_detail(incident_id: int, db: Session = Depends(get_db)):
    data = get_incident(db, incident_id)
    if data is None:
        raise _HTTPException(status_code=404, detail="Incident not found")
    return data
'''
s = pat.sub(lambda m: new, s, count=1)
open(p, "w").write(s)
print("main.py patched")
__PATCH_MAIN__
python3 -c "import ast; ast.parse(open('backend/main.py').read()); print('main.py syntax OK')"
echo "[3/5] main.py patched"

# -----------------------------------------------------------------------------
# Offline tests
# -----------------------------------------------------------------------------
python3 -m pytest --version >/dev/null 2>&1 || pip install -q pytest
echo "[4/5] running offline tests (SQLite in memory, no Gemini, no Postgres)..."
( cd backend && python3 -m pytest -q test_alert_dedup.py )

cat << '__NEXT__'

[5/5] Installed. Nothing has touched your real database yet.

NEXT (in this order):
  1. Check the classification queue BEFORE restarting (a restarted worker spends
     Gemini quota on any 'pending' rows, at 15/min):
        cd backend && python3 -c "
        from database import SessionLocal, ClassificationQueue
        from sqlalchemy import func
        db = SessionLocal()
        print(db.query(ClassificationQueue.status, func.count()).group_by(ClassificationQueue.status).all())"
  2. Run the migration (backend tab, DATABASE_URL exported):
        cd backend && python3 migrate_step8.py
  3. Restart uvicorn (Ctrl+C, then your usual start command).
  4. Verify:
        curl -s localhost:8000/incidents
     should print {"incidents": []} until new alerts arrive.

Rollback: cp .step8_backup_*/database.py .step8_backup_*/main.py to backend/
__NEXT__
