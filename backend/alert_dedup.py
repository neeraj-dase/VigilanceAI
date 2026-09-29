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
