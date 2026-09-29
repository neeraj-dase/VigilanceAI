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
