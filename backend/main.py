import sys, os
import re
import asyncio
import json
import logging
from pathlib import Path
from datetime import datetime, timezone

# ─── Dynamic import paths (portable — no hardcoded /home/kali) ───
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "agent"))
sys.path.insert(0, str(ROOT / "backend"))

from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy import text, func, and_

from database import SessionLocal, init_db, AlertRecord, ClassificationRecord, ReportRecord, ClassificationQueue

# ─── Structured Logging ──────────────────────────────────
LOG_PATH = ROOT / "vigilance.log"
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    handlers=[
        logging.FileHandler(LOG_PATH, encoding="utf-8"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("vigilance-ai")

# Init DB on startup
init_db()
logger.info("VigilanceAI backend starting — database initialized")

# Import agent modules
from agent.classify_alert import classify_alert, parse_llm_output
from agent.classify_with_rag import classify_alert_with_rag
from agent.alert_schema import SAMPLE_ALERTS, NormalizedAlert

app = FastAPI(title="Vigilance AI", version="1.0.0")

from classification_queue_worker import start_queue_worker

def _log_worker_death(task):
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        logger.critical(f"Classification queue worker task died: {exc}", exc_info=exc)

@app.on_event("startup")
async def _start_background_workers():
    worker_task = asyncio.create_task(start_queue_worker())
    worker_task.add_done_callback(_log_worker_death)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://192.168.80.129:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# DB Dependency
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Pydantic schemas
class ClassifyRequest(BaseModel):
    alert: dict

class ReportRequest(BaseModel):
    alert: dict
    classification: Optional[dict] = None

class SaveReportRequest(BaseModel):
    alert_id: str
    severity: str
    agent_name: str
    report_text: str

class SaveClassificationRequest(BaseModel):
    alert_id: str
    severity: str
    reasoning: str
    mitre_tactics: Optional[str] = ""
    recommended_actions: Optional[str] = ""
    verdict: Optional[str] = "NEEDS INVESTIGATION"
    confidence: Optional[str] = "LOW"

# ──────────────────────────────────────────
# ORIGINAL ENDPOINTS
# ──────────────────────────────────────────

@app.get("/")
def root():
    return {"status": "online", "service": "Vigilance AI Backend", "version": "1.0.0"}

@app.post("/classify")
async def classify(request: ClassifyRequest):
    fallback_level = request.alert.get("rule", {}).get("level", 0)
    try:
        logger.info(f"Classify request — alert keys: {list(request.alert.keys())}")
        rag_result = await run_in_threadpool(classify_alert_with_rag, request.alert)
        result = parse_llm_output(rag_result["classification"], fallback_level=fallback_level)
        # Surface RAG/safety-floor diagnostics that parse_llm_output doesn't
        # carry — needed for accuracy_harness.py's per-scenario logging and
        # for tau tuning (Step 3). Never overrides fields parse_llm_output
        # already set; only adds new ones.
        result["top_similarity"] = rag_result.get("top_similarity")
        result["safety_downgraded"] = rag_result.get("safety_downgraded")
        result["mitre_capec_agreement"] = rag_result.get("mitre_capec_agreement")
        logger.info(
            f"RAG-grounded classification complete "
            f"(top_similarity={result['top_similarity']}, "
            f"safety_downgraded={result['safety_downgraded']})"
        )
        return {"success": True, "classification": result}
    except Exception as e:
        logger.exception("Classification failed")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/report")
async def generate_report_endpoint(request: ReportRequest):
    try:
        logger.info(f"Report request — alert: {request.alert.get('id', 'unknown')}")
        from agent.tools.generate_report import generate_report as gen_report
        findings = f"""Alert: {request.alert}\nClassification: {request.classification or {}}"""
        cls = request.classification or {}
        report = await run_in_threadpool(
            gen_report.invoke,
            {
                "findings": findings,
                "verdict": str(cls.get("verdict") or "NEEDS INVESTIGATION"),
                "confidence": str(cls.get("confidence") or "MEDIUM"),
            },
        )
        logger.info("Report generated successfully")
        return {"success": True, "report": report}
    except Exception as e:
        logger.error(f"Report generation failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/classify/sample/{name}")
async def classify_sample(name: str):
    if name not in SAMPLE_ALERTS:
        raise HTTPException(status_code=404, detail=f"Sample '{name}' not found")
    try:
        result = await run_in_threadpool(classify_alert, SAMPLE_ALERTS[name])
        return {"success": True, "alert": SAMPLE_ALERTS[name], "classification": result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ──────────────────────────────────────────
# NEW DATABASE ENDPOINTS
# ──────────────────────────────────────────

@app.get("/alerts")
def get_alerts(
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=200),
    before: str | None = Query(None, description="ISO datetime cursor — return alerts created before this"),
    severity: str | None = Query(None),
    verdict: str | None = Query(None),
    search: str | None = Query(None, description="matches against description"),
):
    latest_classification_ids = (
        db.query(
            ClassificationRecord.alert_id,
            func.max(ClassificationRecord.classified_at).label("max_classified_at"),
        )
        .group_by(ClassificationRecord.alert_id)
        .subquery()
    )

    query = (
        db.query(AlertRecord, ClassificationRecord)
        .outerjoin(
            latest_classification_ids,
            AlertRecord.id == latest_classification_ids.c.alert_id,
        )
        .outerjoin(
            ClassificationRecord,
            and_(
                ClassificationRecord.alert_id == latest_classification_ids.c.alert_id,
                ClassificationRecord.classified_at == latest_classification_ids.c.max_classified_at,
            ),
        )
    )

    if severity:
        query = query.filter(AlertRecord.severity == severity)
    if verdict:
        query = query.filter(ClassificationRecord.verdict == verdict)
    if search:
        query = query.filter(AlertRecord.description.ilike(f"%{search}%"))
    if before:
        try:
            cursor_dt = datetime.fromisoformat(before)
            query = query.filter(AlertRecord.created_at < cursor_dt)
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Invalid 'before' cursor: {before}")

    query = query.order_by(AlertRecord.created_at.desc())

    rows = query.limit(limit + 1).all()
    has_more = len(rows) > limit
    rows = rows[:limit]

    result = []
    for a, cls in rows:
        entry = {
            "id": a.id,
            "timestamp": a.timestamp,
            "rule_id": a.rule_id,
            "rule_level": a.rule_level,
            "description": a.description,
            "agent_name": a.agent_name,
            "agent_ip": a.agent_ip,
            "severity": a.severity,
            "raw_data": a.raw_data,
            "created_at": str(a.created_at),
        }
        # Always expose a stable classification contract to the frontend.
        # When a classification exists, use its AI-generated values.
        # Otherwise return empty values instead of omitting the keys.
        if cls:
            entry["severity"] = cls.severity or a.severity or "UNKNOWN"
            entry["technique"] = cls.mitre_tactics or ""
            entry["reasoning"] = cls.reasoning or ""
            entry["recommended_actions"] = cls.recommended_actions or ""
            entry["verdict"] = cls.verdict or "NEEDS INVESTIGATION"
            entry["confidence"] = cls.confidence or "LOW"
        else:
            # Explicit, not inherited from AlertRecord.severity. Never let
            # an unclassified alert carry a severity that could make the
            # frontend think classification already happened.
            entry["severity"] = "UNKNOWN"
            entry["technique"] = ""
            entry["reasoning"] = ""
            entry["recommended_actions"] = ""
            entry["verdict"] = ""
            entry["confidence"] = ""
        result.append(entry)

    next_cursor = str(rows[-1][0].created_at) if rows and has_more else None

    return {
        "success": True,
        "count": len(result),
        "alerts": result,
        "next_cursor": next_cursor,
        "has_more": has_more,
    }

import re as _re


def _parse_classification_text(classification_text: str) -> dict:
    # Prefer the explicit [SEVERITY] field generated by the classifier.
    # Fall back to the first recognized severity only if the tag is absent.
    severity_m = _re.search(
        r"\[SEVERITY\]\s*(CRITICAL|HIGH|MEDIUM|LOW)\b",
        classification_text,
        _re.IGNORECASE,
    )

    if severity_m:
        sev = severity_m.group(1).strip().upper()
    else:
        sev = "UNKNOWN"
        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if _re.search(rf"\b{_re.escape(s)}\b", classification_text, _re.IGNORECASE):
                sev = s
                break

    verdict_m = _re.search(r"\[VERDICT\]\s*([^\n]+)", classification_text, _re.IGNORECASE)
    confidence_m = _re.search(r"\[CONFIDENCE\]\s*(\w+)", classification_text, _re.IGNORECASE)
    verdict = verdict_m.group(1).strip().upper() if verdict_m else "NEEDS INVESTIGATION"
    confidence = confidence_m.group(1).strip().upper() if confidence_m else "LOW"

    mitre_technique = ""
    for line in classification_text.split("\n"):
        if line.strip().upper().startswith("[TECHNIQUE]"):
            mitre_technique = line.split("]", 1)[-1].strip()
            break

    m = _re.search(r"\[REASONING\]\s*([\s\S]+?)(?=\[RECOMMENDED|$)", classification_text, _re.IGNORECASE)
    reasoning_raw = m.group(1).strip() if m else ""
    reasoning_lines = []
    for line in reasoning_raw.splitlines():
        cleaned = _re.sub(r"^\s*-\s*", "", line).strip()
        if cleaned:
            reasoning_lines.append(cleaned)
    reasoning_formatted = " | ".join(reasoning_lines) if reasoning_lines else reasoning_raw

    recommended_actions_raw = ""
    if "[RECOMMENDED ACTIONS]" in classification_text.upper():
        idx = classification_text.upper().find("[RECOMMENDED ACTIONS]")
        recommended_actions_raw = classification_text[idx + len("[RECOMMENDED ACTIONS]"):].strip()
    recommended_actions_lines = []
    for line in recommended_actions_raw.splitlines():
        cleaned = _re.sub(r"^\s*[-\d.]+\s*", "", line).strip()
        if cleaned:
            recommended_actions_lines.append(cleaned)
    recommended_actions = " | ".join(recommended_actions_lines) if recommended_actions_lines else recommended_actions_raw

    return {
        "severity": sev,
        "verdict": verdict,
        "confidence": confidence,
        "mitre_technique": mitre_technique,
        "reasoning": reasoning_formatted,
        "recommended_actions": recommended_actions,
    }


def _save_classification_result(db, alert_id: str, rag_result: dict):
    """Persist a classification regardless of which worker format supplied it.

    The queue worker may supply either:
      1. the raw RAG result containing ``classification`` text, or
      2. an already-parsed classification dictionary.

    Never stringify an already-parsed dictionary.  Doing so stores the Python
    dict representation as ``reasoning`` and loses the actual AI reasoning.
    """
    parsed = None

    if isinstance(rag_result, dict):
        # Raw classify_alert_with_rag() result.
        classification_text = rag_result.get("classification")
        if isinstance(classification_text, str) and classification_text.strip():
            parsed = _parse_classification_text(classification_text)

        # Already-parsed result from parse_llm_output().
        elif "severity" in rag_result or "reasoning" in rag_result:
            raw_reasoning = rag_result.get("reasoning", "")
            raw_actions = rag_result.get(
                "recommended_actions",
                rag_result.get("recommendedActions", "")
            )

            if isinstance(raw_reasoning, list):
                reasoning = " | ".join(
                    str(x).strip() for x in raw_reasoning if str(x).strip()
                )
            else:
                reasoning = str(raw_reasoning or "").strip()

            if isinstance(raw_actions, list):
                recommended_actions = " | ".join(
                    str(x).strip() for x in raw_actions if str(x).strip()
                )
            else:
                recommended_actions = str(raw_actions or "").strip()

            parsed = {
                "severity": str(rag_result.get("severity") or "UNKNOWN").upper(),
                "verdict": str(
                    rag_result.get("verdict") or "NEEDS INVESTIGATION"
                ).upper(),
                "confidence": str(
                    rag_result.get("confidence") or "LOW"
                ).upper(),
                "mitre_technique": str(
                    rag_result.get(
                        "technique",
                        rag_result.get("mitre_tactics", "")
                    ) or ""
                ).strip(),
                "reasoning": reasoning,
                "recommended_actions": recommended_actions,
            }

    if parsed is None:
        raise ValueError(
            f"Invalid classification result for alert {alert_id}: "
            f"expected RAG text or parsed classification dict"
        )

    record_to_update = (
        db.query(AlertRecord)
        .filter(AlertRecord.id == alert_id)
        .first()
    )

    cls_record = ClassificationRecord(
        alert_id=alert_id,
        severity=parsed["severity"],
        reasoning=parsed["reasoning"],
        mitre_tactics=parsed["mitre_technique"],
        recommended_actions=parsed["recommended_actions"],
        verdict=parsed["verdict"],
        confidence=parsed["confidence"],
    )

    db.add(cls_record)

    if record_to_update:
        record_to_update.severity = parsed["severity"]

    db.commit()

    logger.info(
        f"Alert {alert_id} classified as "
        f"{parsed['severity']} / {parsed['verdict']} "
        f"(confidence={parsed['confidence']})"
    )


def _classify_and_store(alert_id: str, alert: dict):
    """LEGACY PATH — kept for backward compatibility only. New alerts go
    through the classification_queue worker instead (see save_alert)."""
    db = SessionLocal()
    try:
        rag_result = classify_alert_with_rag(alert)
        _save_classification_result(db, alert_id, rag_result)
    except Exception as e:
        logger.warning(f"Background auto-classification failed for {alert_id}: {e}. "
                        f"Alert stays at its last saved severity; can be classified manually later.")
    finally:
        db.close()


@app.post("/alerts/save")
def save_alert(alert: dict, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    existing = db.query(AlertRecord).filter(AlertRecord.id == alert.get("id")).first()
    if existing:
        return {"success": True, "message": "Alert already exists", "id": existing.id}
    record = AlertRecord(
        id=alert.get("id", ""),
        timestamp=alert.get("timestamp", ""),
        rule_id=str(alert.get("rule", {}).get("id", "")),
        rule_level=alert.get("rule", {}).get("level", 0),
        description=alert.get("rule", {}).get("description", ""),
        agent_name=alert.get("agent", {}).get("name", ""),
        agent_ip=alert.get("agent", {}).get("ip", ""),
        # Always UNKNOWN at ingest, regardless of what the raw Wazuh payload's
        # own "severity" field says. Classification is the ONLY process
        # allowed to set a real severity.
        severity="UNKNOWN",
        raw_data=alert
    )
    db.add(record)
    db.commit()
    logger.info(f"Alert saved: {record.id}")

    # Alert is queued for classification, not classified inline — this
    # decouples ingestion (which must stay fast) from Gemini's rate limit
    # (15/min). A background worker drains the queue at a steady pace;
    # queued items survive a backend restart since they're stored in Postgres.
    db.add(ClassificationQueue(alert_id=record.id))
    db.commit()

    return {"success": True, "message": "Alert saved", "id": record.id}

@app.post("/classifications/save")
def save_classification(req: SaveClassificationRequest, db: Session = Depends(get_db)):
    record = ClassificationRecord(
        alert_id=req.alert_id,
        severity=req.severity,
        reasoning=req.reasoning,
        mitre_tactics=req.mitre_tactics,
        recommended_actions=req.recommended_actions,
        verdict=req.verdict,
        confidence=req.confidence,
    )

    db.add(record)

    # Keep AlertRecord synchronized when a classification is manually saved.
    alert_record = (
        db.query(AlertRecord)
        .filter(AlertRecord.id == req.alert_id)
        .first()
    )

    if alert_record:
        alert_record.severity = req.severity

    db.commit()

    logger.info(
        f"Classification saved: alert_id={req.alert_id}, "
        f"severity={req.severity}, verdict={req.verdict}"
    )

    return {
        "success": True,
        "message": "Classification saved",
        "id": record.id
    }

@app.post("/reports/save")
def save_report(req: SaveReportRequest, db: Session = Depends(get_db)):
    record = ReportRecord(
        alert_id=req.alert_id,
        severity=req.severity,
        agent_name=req.agent_name,
        report_text=req.report_text
    )
    db.add(record)
    db.commit()
    logger.info(f"Report saved: alert_id={req.alert_id}")
    return {"success": True, "message": "Report saved", "id": record.id}

@app.get("/reports")
def get_reports(db: Session = Depends(get_db)):
    reports = db.query(ReportRecord).order_by(ReportRecord.created_at.desc()).all()
    alert_ids = [r.alert_id for r in reports]
    alerts_by_id = {}
    if alert_ids:
        for a in db.query(AlertRecord).filter(AlertRecord.id.in_(alert_ids)).all():
            alerts_by_id[a.id] = a
    return {"success": True, "count": len(reports), "reports": [
        {
            "id": r.id,
            "alert_id": r.alert_id,
            "severity": r.severity,
            "agent_name": r.agent_name,
            "description": alerts_by_id[r.alert_id].description if r.alert_id in alerts_by_id else "",
            "report_preview": r.report_text[:200] + "..." if len(r.report_text) > 200 else r.report_text,
            "created_at": str(r.created_at)
        } for r in reports
    ]}

@app.get("/reports/{report_id}")
def get_report_by_id(report_id: int, db: Session = Depends(get_db)):
    report = db.query(ReportRecord).filter(ReportRecord.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return {
        "success": True,
        "report": {
            "id": report.id,
            "alert_id": report.alert_id,
            "severity": report.severity,
            "agent_name": report.agent_name,
            "report_text": report.report_text,
            "created_at": str(report.created_at)
        }
    }

# ──────────────────────────────────────────
# NEW ENDPOINTS — Health, Stats, Ingest, Logs
# ──────────────────────────────────────────

@app.get("/health")
def health_check(db: Session = Depends(get_db)):
    status = {
        "api": True,
        "database": False,
        "gemini": False,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
    try:
        db.execute(text("SELECT 1"))
        status["database"] = True
    except Exception:
        pass
    try:
        import google.generativeai as genai
        genai.configure(api_key=os.environ["GEMINI_API_KEY"])  # or however classify_with_rag.py loads it
        list(genai.list_models())
        status["gemini"] = True
    except Exception:
        status["gemini"] = False
    return status


@app.get("/classifications")
def get_classifications(db: Session = Depends(get_db)):
    """List all saved classifications."""
    records = db.query(ClassificationRecord).order_by(ClassificationRecord.classified_at.desc()).all()
    return {"success": True, "count": len(records), "classifications": [
        {
            "id": r.id,
            "alert_id": r.alert_id,
            "severity": r.severity,
            "reasoning": r.reasoning or "",
            "mitre_tactics": r.mitre_tactics or "",
            "recommended_actions": r.recommended_actions or "",
            "verdict": r.verdict or "NEEDS INVESTIGATION",
            "confidence": r.confidence or "LOW",
            "classified_at": str(r.classified_at)
        } for r in records
    ]}


@app.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    """Aggregated stats for the SOC dashboard."""
    total_alerts = db.query(func.count(AlertRecord.id)).scalar() or 0
    total_classifications = db.query(func.count(ClassificationRecord.id)).scalar() or 0
    total_reports = db.query(func.count(ReportRecord.id)).scalar() or 0
    severity_counts = {}
    rows = db.query(AlertRecord.severity, func.count(AlertRecord.id)).group_by(AlertRecord.severity).all()
    for sev, cnt in rows:
        severity_counts[sev or "UNKNOWN"] = cnt
    return {"success": True, "stats": {
        "total_alerts": total_alerts,
        "total_classifications": total_classifications,
        "total_reports": total_reports,
        "severity_counts": severity_counts
    }}


@app.get("/logs")
def get_logs(lines: int = 50):
    """Fetch recent application log entries."""
    if not LOG_PATH.exists():
        return {"success": True, "logs": [], "message": "No log file yet"}
    with open(LOG_PATH, "r", encoding="utf-8") as f:
        all_lines = f.readlines()
    return {"success": True, "count": len(all_lines), "logs": all_lines[-lines:]}
