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
