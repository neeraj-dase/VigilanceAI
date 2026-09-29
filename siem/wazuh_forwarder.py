#!/usr/bin/env python3
"""
wazuh_forwarder.py — Wazuh → FastAPI Live Alert Bridge
-------------------------------------------------------
Project: VigilanceAI — Autonomous Security Surveillance

Purpose
-------
Reads Wazuh Manager's alerts.json continuously and sends EVERY valid
Wazuh alert to FastAPI:

    1. POST /alerts/save
       Persists the raw Wazuh alert so it appears on the VigilanceAI
       dashboard.

    2. POST /classify
       Optionally sends the normalized alert for AI classification.

The important design rule is:
    NO WAZUH RULE-ID FILTER
    NO MINIMUM ALERT-LEVEL FILTER

Therefore every valid JSON alert written to alerts.json is persisted
to the dashboard. Classification failures do NOT prevent dashboard
ingestion.

Run:
    python3 siem/wazuh_forwarder.py --run

Test:
    python3 siem/wazuh_forwarder.py --test

Background:
    nohup python3 siem/wazuh_forwarder.py --run > siem/forwarder.log 2>&1 &

Stop:
    kill "$(cat siem/forwarder.pid)"
"""

import json
import os
import re
import sys
import time
import subprocess
import signal
import logging
import threading
import urllib.request
import urllib.error
from datetime import datetime, timezone

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    requests = None
    REQUESTS_AVAILABLE = False


# ============================================================
# CONFIGURATION
# ============================================================

FASTAPI_BASE = "http://localhost:8000"

FASTAPI_CLASSIFY_ENDPOINT = f"{FASTAPI_BASE}/classify"
FASTAPI_ALERTS_SAVE_ENDPOINT = f"{FASTAPI_BASE}/alerts/save"
FASTAPI_CLASSIFICATIONS_SAVE_ENDPOINT = f"{FASTAPI_BASE}/classifications/save"

WAZUH_MANAGER_CONTAINER = "single-node-wazuh.manager-1"
WAZUH_ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"

POLL_INTERVAL = 5
REQUEST_TIMEOUT = 15
GEMINI_TIMEOUT = 60

# IMPORTANT:
# Every Wazuh alert is forwarded. These are intentionally unused as
# filters, because the dashboard must receive all alerts.
MIN_ALERT_LEVEL = 0
SKIP_RULE_IDS = set()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIEM_DIR = os.path.join(BASE_DIR, "siem")
LOG_FILE = os.path.join(SIEM_DIR, "forwarder.log")
PID_FILE = os.path.join(SIEM_DIR, "forwarder.pid")

os.makedirs(SIEM_DIR, exist_ok=True)


# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(LOG_FILE, mode="a"),
    ],
)

log = logging.getLogger("wazuh_forwarder")


# ============================================================
# GRACEFUL SHUTDOWN
# ============================================================

_running = True


def _handle_signal(signum, frame):
    global _running
    log.info("Shutdown signal received — stopping forwarder...")
    _running = False


signal.signal(signal.SIGINT, _handle_signal)
signal.signal(signal.SIGTERM, _handle_signal)


# ============================================================
# NORMALIZATION
# ============================================================

def _as_list(value):
    """Normalize a Wazuh field that may be a list, string, or None."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        return [value]
    return [str(value)]


def _infer_category(groups, description):
    groups_lower = [str(g).lower() for g in _as_list(groups)]
    desc_lower = str(description or "").lower()

    if any(g in groups_lower for g in (
        "authentication_failed",
        "authentication_failures",
        "sshd",
    )):
        return "brute_force"

    if any(g in groups_lower for g in (
        "rootcheck",
        "rootkit",
        "trojan",
    )):
        return "malware"

    if any(g in groups_lower for g in (
        "recon",
        "scan",
        "nmap",
    )):
        return "reconnaissance"

    if any(g in groups_lower for g in (
        "privilege_escalation",
        "sudo",
    )):
        return "privilege_escalation"

    if "brute" in desc_lower or "authentication fail" in desc_lower:
        return "brute_force"

    if "rootkit" in desc_lower or "hidden" in desc_lower:
        return "malware"

    if "scan" in desc_lower or "port" in desc_lower:
        return "reconnaissance"

    return "other"


def normalize_alert(raw):
    """Convert a raw Wazuh alert into VigilanceAI's normalized shape."""
    agent = raw.get("agent") or {}
    rule = raw.get("rule") or {}
    data = raw.get("data") or {}
    mitre = rule.get("mitre") or {}

    technique_ids = _as_list(mitre.get("id"))
    technique_names = _as_list(mitre.get("technique"))
    groups = _as_list(rule.get("groups"))

    category = _infer_category(
        groups,
        rule.get("description", ""),
    )

    src_ip = data.get("srcip") or data.get("src_ip")
    dst_ip = data.get("dstip") or data.get("dst_ip") or agent.get("ip")

    username = (
        data.get("dstuser")
        or data.get("srcuser")
        or data.get("user")
        or data.get("username")
    )

    process_name = data.get("process") or data.get("process_name")

    file_hash = (
        data.get("md5")
        or data.get("sha256")
        or data.get("sha1")
    )

    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0

    return {
        "alert_id": raw.get(
            "id",
            f"wazuh-{int(time.time() * 1000)}",
        ),
        "timestamp": raw.get(
            "timestamp",
            datetime.now(timezone.utc).isoformat(),
        ),
        "source": {
            "agent_id": agent.get("id", "unknown"),
            "agent_name": agent.get("name", "unknown"),
            "agent_ip": agent.get("ip", "unknown"),
        },
        "rule": {
            "id": str(rule.get("id", "0")),
            "description": rule.get("description", "Unknown"),
            "level": level,
            "groups": groups,
        },
        "category": category,
        "raw_log": str(
            raw.get("full_log", raw.get("message", ""))
        )[:500],
        "indicators": {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": data.get("srcport"),
            "dst_port": data.get("dstport"),
            "username": username,
            "process_name": process_name,
            "file_hash": file_hash,
        },
        "mitre_hint": {
            "technique_id": technique_ids[0] if technique_ids else None,
            "technique_name": (
                technique_names[0] if technique_names else None
            ),
        },
        "status": "new",
    }


# ============================================================
# ALERT FILTER
# ============================================================

def should_forward(raw):
    """
    Every valid Wazuh alert must be forwarded.

    This intentionally does NOT filter by:
      - rule ID
      - alert level
      - source IP
      - MITRE technique
      - agent name
      - alert group

    Some legitimate Wazuh alerts, such as Rule 533, do not have a
    source IP or MITRE technique. They must still reach the dashboard.
    """
    return isinstance(raw, dict) and bool(raw)


# ============================================================
# FASTAPI HTTP HELPERS
# ============================================================

def _post_json(url, payload, timeout):
    """POST JSON and return (status_code, response_json/text)."""
    body = json.dumps(payload).encode("utf-8")

    if REQUESTS_AVAILABLE:
        response = requests.post(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            timeout=timeout,
        )

        try:
            response_data = response.json()
        except ValueError:
            response_data = response.text[:1000]

        return response.status_code, response_data

    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            text = response.read().decode("utf-8", errors="replace")

            try:
                response_data = json.loads(text)
            except json.JSONDecodeError:
                response_data = text[:1000]

            return response.status, response_data

    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode(
            "utf-8",
            errors="replace",
        )
        return exc.code, body_text[:1000]


def _check_fastapi_available():
    try:
        if REQUESTS_AVAILABLE:
            response = requests.get(
                f"{FASTAPI_BASE}/",
                timeout=3,
            )
            return response.status_code == 200

        request = urllib.request.Request(f"{FASTAPI_BASE}/")
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status == 200

    except Exception:
        return False


# ============================================================
# DATABASE / DASHBOARD INGESTION
# ============================================================

def _severity_from_level(level):
    if level >= 12:
        return "CRITICAL"
    if level >= 8:
        return "HIGH"
    if level >= 4:
        return "MEDIUM"
    return "LOW"


def _save_alert_thread(raw):
    """
    Persist EVERY raw Wazuh alert to FastAPI /alerts/save.

    This operation is intentionally independent from AI classification.
    Even if /classify fails, the dashboard still receives the alert.
    """
    alert_id = raw.get("id", "unknown")
    rule = raw.get("rule") or {}

    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0

    payload = dict(raw)
    payload["severity"] = _severity_from_level(level)

    try:
        status, response = _post_json(
            FASTAPI_ALERTS_SAVE_ENDPOINT,
            payload,
            REQUEST_TIMEOUT,
        )

        if 200 <= status < 300:
            log.info(
                f"  ✓ SAVED   [{level:2d}] "
                f"Rule {rule.get('id', '0')} "
                f"(alert {alert_id})"
            )
        else:
            log.error(
                f"  ✗ /alerts/save HTTP {status} "
                f"for {alert_id}: {str(response)[:300]}"
            )

    except Exception as exc:
        log.error(
            f"  ✗ /alerts/save failed for {alert_id}: {exc}"
        )


def save_alert_async(raw):
    thread = threading.Thread(
        target=_save_alert_thread,
        args=(raw,),
        daemon=True,
    )
    thread.start()


# ============================================================
# CLASSIFICATION
# ============================================================

_pending_lock = threading.Lock()
_pending_count = 0
_classify_semaphore = threading.Semaphore(1)


def _normalize_classification_response(response):
    """
    Normalize the FastAPI /classify response into one clean structure.

    /classify may return either:
      - classification as a structured dict
      - classification as a tagged text block

    Never store the Python dictionary itself as reasoning.
    """
    if isinstance(response, dict):
        classification = response.get("classification", response)
    else:
        classification = response

    # ------------------------------------------------------------
    # CASE 1: structured classification dictionary
    # ------------------------------------------------------------
    if isinstance(classification, dict):
        severity = str(
            classification.get("severity")
            or classification.get("SEVERITY")
            or "UNKNOWN"
        ).strip().upper()

        technique = str(
            classification.get("technique")
            or classification.get("mitre_technique")
            or classification.get("mitre_tactics")
            or ""
        ).strip()

        verdict = str(
            classification.get("verdict")
            or "NEEDS INVESTIGATION"
        ).strip().upper()

        confidence = str(
            classification.get("confidence")
            or "LOW"
        ).strip().upper()

        reasoning_value = (
            classification.get("reasoning")
            or []
        )

        if isinstance(reasoning_value, list):
            reasoning_items = []
            for item in reasoning_value:
                item = str(item).strip()
                if not item:
                    continue
                if item.upper() == "[RECOMMENDED ACTIONS]":
                    continue
                reasoning_items.append(item)
            reasoning = " | ".join(reasoning_items)
        else:
            reasoning = str(reasoning_value).strip()

        actions_value = (
            classification.get("recommended_actions")
            or classification.get("recommendedActions")
            or []
        )

        if isinstance(actions_value, list):
            action_items = []
            for item in actions_value:
                item = str(item).strip()
                if not item:
                    continue
                if item.upper() == "[RECOMMENDED ACTIONS]":
                    continue
                action_items.append(item)
            recommended_actions = " | ".join(action_items)
        else:
            recommended_actions = str(actions_value).strip()

        # Remove an accidental section marker if the LLM included it
        # inside the reasoning/action arrays.
        reasoning = re.sub(
            r"\s*\|\s*\[RECOMMENDED ACTIONS\]\s*",
            " | ",
            reasoning,
            flags=re.IGNORECASE,
        ).strip(" |")

        recommended_actions = re.sub(
            r"\[RECOMMENDED ACTIONS\]\s*",
            "",
            recommended_actions,
            flags=re.IGNORECASE,
        ).strip(" |")

        return {
            "severity": severity,
            "mitre_technique": technique,
            "verdict": verdict,
            "confidence": confidence,
            "reasoning": reasoning,
            "recommended_actions": recommended_actions,
        }

    # ------------------------------------------------------------
    # CASE 2: tagged text classification
    # ------------------------------------------------------------
    classification_full = str(classification or "").strip()

    severity = "UNKNOWN"
    mitre_technique = ""
    verdict = "NEEDS INVESTIGATION"
    confidence = "LOW"

    reasoning_lines = []
    recommended_action_lines = []

    current_section = None

    for raw_line in classification_full.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        upper_line = line.upper()

        if upper_line.startswith("[VERDICT]"):
            verdict = line.split("]", 1)[-1].strip().upper()
            current_section = None
            continue

        if upper_line.startswith("[CONFIDENCE]"):
            confidence = line.split("]", 1)[-1].strip().upper()
            current_section = None
            continue

        if upper_line.startswith("[SEVERITY]"):
            severity = line.split("]", 1)[-1].strip().upper()
            current_section = None
            continue

        if upper_line.startswith("[TECHNIQUE]"):
            mitre_technique = line.split("]", 1)[-1].strip()
            current_section = None
            continue

        if upper_line.startswith("[REASONING]"):
            current_section = "reasoning"
            continue

        if upper_line.startswith("[RECOMMENDED ACTIONS]"):
            current_section = "actions"
            continue

        cleaned = line.lstrip("-•").strip()

        if current_section == "reasoning":
            reasoning_lines.append(cleaned)

        elif current_section == "actions":
            recommended_action_lines.append(cleaned)

    # Fallback only when a tagged severity was not supplied.
    if severity == "UNKNOWN":
        upper = classification_full.upper()
        for value in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if re.search(rf"\b{re.escape(value)}\b", upper):
                severity = value
                break

    return {
        "severity": severity,
        "mitre_technique": mitre_technique,
        "verdict": verdict,
        "confidence": confidence,
        "reasoning": " | ".join(reasoning_lines),
        "recommended_actions": " | ".join(
            recommended_action_lines
        ),
    }


def _parse_classification_text(classification_full):
    """
    Backward-compatible parser for callers that provide tagged text.
    """
    return _normalize_classification_response(classification_full)


def _save_classification(alert_id, classification):
    """
    Save a clean AI classification to FastAPI.

    `classification` may be either:
      - the structured dictionary returned by /classify
      - the raw tagged classification text
    """
    parsed = _normalize_classification_response(classification)

    payload = {
        "alert_id": alert_id,
        "severity": parsed["severity"],
        "reasoning": parsed["reasoning"],
        "mitre_tactics": parsed["mitre_technique"],
        "recommended_actions": parsed["recommended_actions"],
        "verdict": parsed["verdict"],
        "confidence": parsed["confidence"],
    }

    try:
        status, response = _post_json(
            FASTAPI_CLASSIFICATIONS_SAVE_ENDPOINT,
            payload,
            REQUEST_TIMEOUT,
        )

        if 200 <= status < 300:
            log.info(
                f"     ✓ Classification saved for {alert_id}"
            )
        else:
            log.warning(
                f"     ⚠ /classifications/save HTTP {status}: "
                f"{str(response)[:300]}"
            )

    except Exception as exc:
        log.warning(
            f"     ✗ Classification save failed "
            f"for {alert_id}: {exc}"
        )


def _post_alert_thread(normalized):
    """
    Send one normalized alert to /classify.

    Classification is best-effort. It NEVER controls whether the
    alert appears in the dashboard.

    IMPORTANT:
    The /classify endpoint can return `classification` as a dictionary.
    That dictionary must be parsed into individual fields before saving.
    Otherwise the entire dictionary appears inside REASONING.
    """
    global _pending_count

    alert_id = normalized["alert_id"]
    rule = normalized.get("rule") or {}

    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0

    rule_id = str(rule.get("id", "0"))
    description = str(
        rule.get("description", "Unknown")
    )[:60]

    log.info(
        f"  ↑ CLASSIFY [{level:2d}] "
        f"Rule {rule_id}: {description} "
        f"(alert {alert_id})"
    )

    payload = {
        "alert": normalized
    }

    try:
        status, response = _post_json(
            FASTAPI_CLASSIFY_ENDPOINT,
            payload,
            GEMINI_TIMEOUT,
        )

        if 200 <= status < 300:
            # Keep the complete response. _save_classification()
            # understands both structured dictionaries and tagged text.
            if isinstance(response, dict):
                classification = response.get(
                    "classification",
                    response,
                )
            else:
                classification = response

            parsed = _normalize_classification_response(
                classification
            )

            log.info(
                f"  ✓ CLASSIFIED [{level:2d}] "
                f"Rule {rule_id}: {description}"
            )

            log.info(
                f"     → Severity: {parsed['severity']}"
            )

            log.info(
                f"     → Technique: "
                f"{parsed['mitre_technique']}"
            )

            log.info(
                f"     → Verdict: "
                f"{parsed['verdict']}"
            )

            log.info(
                f"     → Confidence: "
                f"{parsed['confidence']}"
            )

            _save_classification(
                alert_id,
                classification,
            )

        else:
            log.warning(
                f"  ⚠ /classify HTTP {status} "
                f"for {alert_id}: {str(response)[:300]}"
            )

    except Exception as exc:
        log.warning(
            f"  ✗ /classify failed for {alert_id}: {exc}"
        )

    finally:
        with _pending_lock:
            _pending_count = max(
                0,
                _pending_count - 1
            )


def _post_alert_thread_limited(normalized):
    with _classify_semaphore:
        _post_alert_thread(normalized)


def forward_async(normalized):
    global _pending_count

    with _pending_lock:
        _pending_count += 1

    thread = threading.Thread(
        target=_post_alert_thread_limited,
        args=(normalized,),
        daemon=True,
    )
    thread.start()


# ============================================================
# WAZUH FILE ACCESS
# ============================================================

def _docker_exec(*command):
    """Run a command inside the Wazuh manager container."""
    return subprocess.run(
        [
            "docker",
            "exec",
            WAZUH_MANAGER_CONTAINER,
            *command,
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )


def _get_current_line_count():
    try:
        result = _docker_exec(
            "wc",
            "-l",
            WAZUH_ALERTS_FILE,
        )

        if result.returncode != 0:
            log.warning(
                "Could not read alerts.json line count: "
                + result.stderr.strip()
            )
            return 0

        parts = result.stdout.strip().split()

        if not parts:
            return 0

        return int(parts[0])

    except Exception as exc:
        log.warning(
            f"Could not determine alerts.json size: {exc}"
        )
        return 0


def _read_new_lines(from_line):
    """
    Read JSON lines beginning at from_line + 1.

    Invalid/partial lines are ignored rather than crashing the
    forwarder.
    """
    try:
        result = _docker_exec(
            "tail",
            "-n",
            f"+{from_line + 1}",
            WAZUH_ALERTS_FILE,
        )

        if result.returncode != 0:
            log.warning(
                "Could not read new alerts: "
                + result.stderr.strip()
            )
            return []

        alerts = []

        for line_number, line in enumerate(
            result.stdout.splitlines(),
            start=from_line + 1,
        ):
            line = line.strip()

            if not line:
                continue

            try:
                alert = json.loads(line)

                if isinstance(alert, dict):
                    alerts.append(alert)
                else:
                    log.warning(
                        f"Ignoring non-object JSON at line "
                        f"{line_number}"
                    )

            except json.JSONDecodeError as exc:
                log.warning(
                    f"Ignoring invalid JSON at alerts.json "
                    f"line {line_number}: {exc}"
                )

        return alerts

    except Exception as exc:
        log.warning(
            f"Error reading alerts.json: {exc}"
        )
        return []


def _container_available():
    try:
        result = subprocess.run(
            [
                "docker",
                "inspect",
                "-f",
                "{{.State.Running}}",
                WAZUH_MANAGER_CONTAINER,
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )

        return (
            result.returncode == 0
            and result.stdout.strip().lower() == "true"
        )

    except Exception:
        return False


# ============================================================
# MAIN FORWARDER
# ============================================================

def run_forwarder():
    global _running

    _running = True

    log.info("=" * 70)
    log.info("  VigilanceAI — Wazuh Alert Forwarder")
    log.info("=" * 70)
    log.info(f"  Wazuh container : {WAZUH_MANAGER_CONTAINER}")
    log.info(f"  Alerts file     : {WAZUH_ALERTS_FILE}")
    log.info(f"  FastAPI save    : {FASTAPI_ALERTS_SAVE_ENDPOINT}")
    log.info(f"  FastAPI classify: {FASTAPI_CLASSIFY_ENDPOINT}")
    log.info("  Alert policy    : ALL VALID WAZUH ALERTS")
    log.info("  Rule filtering  : DISABLED")
    log.info("  Level filtering : DISABLED")
    log.info(f"  Poll interval   : {POLL_INTERVAL}s")
    log.info("=" * 70)

    try:
        with open(PID_FILE, "w") as pid_file:
            pid_file.write(str(os.getpid()))
    except Exception as exc:
        log.warning(f"Could not write PID file: {exc}")

    if not _container_available():
        log.error(
            f"Wazuh manager container is not running: "
            f"{WAZUH_MANAGER_CONTAINER}"
        )
        _cleanup_pid()
        return

    if _check_fastapi_available():
        log.info("✓ FastAPI backend is reachable")
    else:
        log.error(
            "✗ FastAPI backend is NOT reachable. "
            "Start it before expecting dashboard ingestion."
        )

    current_line = _get_current_line_count()

    if current_line < 0:
        current_line = 0

    log.info(
        f"✓ Bookmarked alerts.json at line {current_line}"
    )
    log.info(
        "  Watching for NEW alerts..."
    )
    log.info(
        "  Existing alerts before this point will not be replayed."
    )
    log.info("")

    forwarded = 0
    invalid = 0
    save_attempts = 0

    try:
        while _running:
            try:
                if not _container_available():
                    log.error(
                        "Wazuh manager container is not running. "
                        "Retrying..."
                    )
                    time.sleep(POLL_INTERVAL)
                    continue

                new_count = _get_current_line_count()

                # Handle truncation / rotation.
                if new_count < current_line:
                    log.warning(
                        f"alerts.json line count moved backwards "
                        f"({current_line} → {new_count}). "
                        "Resetting bookmark to 0."
                    )
                    current_line = 0

                if new_count > current_line:
                    new_alerts = _read_new_lines(current_line)

                    for raw in new_alerts:
                        if not should_forward(raw):
                            invalid += 1
                            continue

                        rule = raw.get("rule") or {}

                        try:
                            level = int(
                                rule.get("level", 0)
                            )
                        except (TypeError, ValueError):
                            level = 0

                        rule_id = str(
                            rule.get("id", "0")
                        )

                        # ------------------------------------------------
                        # CRITICAL: dashboard persistence happens FIRST.
                        # It is independent from AI classification.
                        # ------------------------------------------------
                        save_alert_async(raw)
                        save_attempts += 1

                        # ------------------------------------------------
                        # AI classification is best-effort.
                        # ------------------------------------------------
                        normalized = normalize_alert(raw)
                        forward_async(normalized)

                        forwarded += 1

                        log.info(
                            f"  → ACCEPTED [{level:2d}] "
                            f"Rule {rule_id}: "
                            f"{str(rule.get('description', 'Unknown'))[:70]}"
                        )

                    current_line = new_count

                    if new_alerts:
                        log.info(
                            f"  Stats: {forwarded} accepted | "
                            f"{save_attempts} dashboard-save attempts | "
                            f"{invalid} invalid | "
                            f"{_pending_count} awaiting classification"
                        )

                time.sleep(POLL_INTERVAL)

            except Exception as exc:
                log.exception(
                    f"Forwarder loop error: {exc}"
                )
                time.sleep(POLL_INTERVAL)

    finally:
        log.info(
            f"Stopping — waiting for "
            f"{_pending_count} classification request(s)..."
        )

        for _ in range(60):
            with _pending_lock:
                pending = _pending_count

            if pending <= 0:
                break

            time.sleep(1)

        log.info(
            f"Forwarder stopped. "
            f"Accepted: {forwarded} | "
            f"Dashboard-save attempts: {save_attempts} | "
            f"Invalid: {invalid}"
        )

        _cleanup_pid()


def _cleanup_pid():
    try:
        if os.path.exists(PID_FILE):
            os.remove(PID_FILE)
    except Exception:
        pass


# ============================================================
# TEST MODE
# ============================================================

def run_test():
    print("\n" + "=" * 70)
    print("  VigilanceAI — Wazuh Forwarder Test")
    print("=" * 70)

    print("\n[Test 1] Wazuh manager container")
    if _container_available():
        print(f"  ✓ Running: {WAZUH_MANAGER_CONTAINER}")
    else:
        print(
            f"  ✗ NOT RUNNING: {WAZUH_MANAGER_CONTAINER}"
        )
        return

    print("\n[Test 2] FastAPI")
    if _check_fastapi_available():
        print("  ✓ FastAPI reachable at localhost:8000")
    else:
        print("  ✗ FastAPI not reachable")

    print("\n[Test 3] alerts.json")
    line_count = _get_current_line_count()
    print(f"  ✓ alerts.json contains {line_count} lines")

    if line_count == 0:
        print("  ! No alerts found")
        return

    start_line = max(0, line_count - 5)
    recent = _read_new_lines(start_line)

    print(
        f"  ✓ Read {len(recent)} recent valid alert(s)"
    )

    print("\n[Test 4] Filtering policy")

    accepted = 0

    for raw in recent:
        rule = raw.get("rule") or {}

        if should_forward(raw):
            accepted += 1

            print(
                f"  ✓ ACCEPT "
                f"Rule {rule.get('id', '0')} "
                f"| Level {rule.get('level', 0)} "
                f"| {str(rule.get('description', 'Unknown'))[:60]}"
            )
        else:
            print(
                f"  ✗ REJECT "
                f"Rule {rule.get('id', '0')}"
            )

    print(
        f"\n  Result: {accepted}/{len(recent)} "
        f"alerts accepted"
    )

    print("\n[Test 5] Normalization")

    if recent:
        normalized = normalize_alert(recent[0])

        print(
            f"  ✓ Alert ID : "
            f"{normalized['alert_id']}"
        )
        print(
            f"  ✓ Rule     : "
            f"{normalized['rule']['id']}"
        )
        print(
            f"  ✓ Level    : "
            f"{normalized['rule']['level']}"
        )
        print(
            f"  ✓ Category : "
            f"{normalized['category']}"
        )
        print(
            f"  ✓ Source IP: "
            f"{normalized['indicators']['src_ip']}"
        )

    print("\n" + "=" * 70)
    print("  ALL-ALERT FORWARDING POLICY: ENABLED")
    print("  Run live: python3 siem/wazuh_forwarder.py --run")
    print("=" * 70)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    if "--run" in sys.argv:
        run_forwarder()
    elif "--test" in sys.argv:
        run_test()
    else:
        run_test()
