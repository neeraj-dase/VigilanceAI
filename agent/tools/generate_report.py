"""
generate_report.py — Tool 5 for Vigilance AI ReAct Agent
---------------------------------------------------------
Project: Vigilance AI

Generates a structured SOC incident report from the findings
gathered by the other 4 tools. This is always the LAST tool
the agent calls — it synthesizes everything into a final report.

Classifier: Google Gemini API (gemini-3.5-flash-lite) — same model
used for alert classification, for consistency and speed. No local
Ollama fallback (removed from this environment); if Gemini is
unavailable, a structured report built from the classification data
is returned instead (same section layout as the LLM report) so the
analyst still gets something usable.

Step 6 (truthful reports): every action in a report is a RECOMMENDATION.
The prompt forbids completed-action wording, and a post-check logs a
warning if the LLM output still contains it.
"""

import sys
import os
import re
import ast
import logging
sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from langchain.tools import tool
from datetime import datetime
from dotenv import load_dotenv, find_dotenv

# Load .env by walking up from THIS FILE's location, not the process's
# CWD — generate_report.py lives in agent/tools/ but .env is at
# agent/.env, and plain load_dotenv() only reliably finds it if the
# backend happens to have been launched with that exact CWD.
load_dotenv(find_dotenv(usecwd=False))

logger = logging.getLogger(__name__)

# Same multi-key pool as classify_with_rag.py — the .env only defines
# GEMINI_API_KEY_1..4, never a plain GEMINI_API_KEY, so reading just
# GEMINI_API_KEY (as this file used to) always resolved to None even
# once the .env itself loaded correctly.
GEMINI_API_KEYS = [
    k for k in [
        os.getenv("GEMINI_API_KEY_1", os.getenv("GEMINI_API_KEY")),
        os.getenv("GEMINI_API_KEY_2"),
        os.getenv("GEMINI_API_KEY_3"),
        os.getenv("GEMINI_API_KEY_4"),
    ] if k
]
GEMINI_API_KEY = GEMINI_API_KEYS[0] if GEMINI_API_KEYS else None
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
GEMINI_TIMEOUT_SECONDS = 30

VALID_VERDICTS = {"TRUE POSITIVE", "FALSE POSITIVE", "NEEDS INVESTIGATION"}
VALID_CONFIDENCE = {"HIGH", "MEDIUM", "LOW"}

# Past-tense / completed-action wording that must never appear in a report
# unless an analyst has confirmed it (Step 6 "Done when").
_BANNED_WORDING = re.compile(
    r"\b(resolved|isolated|quarantined|terminated|remediated|"
    r"verified as secure|successfully)\b",
    re.IGNORECASE,
)


# ─────────────────────────────────────────────
# 1. REPORT PROMPT
#    NOTE: {timestamp} is filled in at call time now (previously this
#    was baked in at module import time via .replace(), which meant
#    every report generated in a long-running process showed the same
#    stale timestamp — fixed here).
#
#    NOTE: {verdict}/{confidence} are injected directly from the
#    classifications table (same approach used for {top_technique} in
#    classify_with_rag.py) rather than left for Gemini to infer. This
#    avoids the same mismatch bug fixed for [TECHNIQUE]/[REASONING] —
#    the report must never disagree with the badge already shown in
#    AlertCard.tsx.
#
#    NOTE (Step 6): Status options no longer include "Contained", and the
#    prompt explicitly forbids completed-action wording. Do not add curly
#    braces to the static text below (str.format is used on this template).
# ─────────────────────────────────────────────
REPORT_PROMPT_TEMPLATE = """You are a senior SOC analyst writing a formal incident report.

Based on the following investigation findings, write a complete,
structured incident report:

FINDINGS:
{findings}

The AI triage verdict and confidence below have ALREADY been determined
by the classification pipeline and are final. You MUST reproduce these
two values verbatim in the INCIDENT CLASSIFICATION section below, and
your Executive Summary and Analyst Notes must be consistent with them
(do not contradict, soften, or re-derive a different verdict):

VERDICT: {verdict}
CONFIDENCE: {confidence}

Write the report in this EXACT format:

================================================
VIGILANCE AI — INCIDENT REPORT
Generated: {timestamp}
================================================

EXECUTIVE SUMMARY:
<2-3 sentences summarizing what happened, severity, and impact>

INCIDENT CLASSIFICATION:
- Severity: <CRITICAL | HIGH | MEDIUM | LOW>
- Category: <Attack type e.g. Brute Force, Rootkit, etc.>
- Status: <Under Investigation | Pending Analyst Confirmation>
- AI Verdict: {verdict}
- AI Confidence: {confidence}

AFFECTED SYSTEMS:
- <host name and IP>

ATTACK DETAILS:
- <key finding 1 from the investigation>
- <key finding 2>
- <key finding 3>

MITRE ATT&CK MAPPING:
- <technique ID and name>
- <tactic category>

CVE REFERENCES (if applicable):
- <CVE ID and severity, or "None identified">

RECOMMENDED ACTIONS (ANALYST APPROVAL REQUIRED - NONE EXECUTED):
1. <Immediate action — do within 1 hour>
2. <Short term — do within 24 hours>
3. <Long term — do within 1 week>

ANALYST NOTES:
<Any additional context or observations, consistent with the verdict above>
================================================

Every action in this report is a RECOMMENDATION. Never state or imply that
any action has already been taken or completed. Do not describe the host as
isolated, contained, resolved, remediated, or secure.

Write real, specific content only — do not leave any angle-bracket
placeholders in your output.
"""


# ─────────────────────────────────────────────
# 2. HELPERS (fallback report + error handling)
# ─────────────────────────────────────────────
def _short_reason(e: Exception) -> str:
    """
    One-line, PDF-safe reason for the fallback note. The full error
    (protobuf dump, quota IDs, model name) goes to server logs only —
    it must never be embedded in a report the analyst downloads.
    """
    msg = str(e).lower()
    if "429" in msg or "quota" in msg or "rate limit" in msg:
        return "rate limit or quota exceeded"
    if "timeout" in msg or "deadline" in msg or "504" in msg:
        return "request timed out"
    if "not set" in msg or "api_key" in msg:
        return "API key not configured"
    return "service error"


def _as_list(v) -> list:
    """Normalize reasoning / actions that may be a list or a ' | '-joined string."""
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    if isinstance(v, str):
        return [x.strip() for x in v.split("|") if x.strip()]
    return []


def _parse_findings(findings: str) -> tuple:
    """
    Recover the 'Alert: {...}' and 'Classification: {...}' repr lines
    (built by main.py) back into dicts. Returns ({}, {}) for anything
    that can't be parsed — the fallback then degrades gracefully
    instead of crashing.
    """
    alert, cls = {}, {}
    for line in (findings or "").splitlines():
        s = line.strip()
        try:
            if s.startswith("Alert:"):
                alert = ast.literal_eval(s[len("Alert:"):].strip())
            elif s.startswith("Classification:"):
                cls = ast.literal_eval(s[len("Classification:"):].strip())
        except (ValueError, SyntaxError):
            pass
    return (alert if isinstance(alert, dict) else {},
            cls if isinstance(cls, dict) else {})


def _fallback_report(findings: str, verdict: str, confidence: str, reason: str) -> str:
    """
    Report used when the LLM is unavailable. Same section layout as the
    LLM report (so the PDF looks identical), built purely from the
    classification data. All actions are phrased as recommendations.
    """
    alert, cls = _parse_findings(findings)
    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}
    data = alert.get("data") or {}

    host = agent.get("name", "unknown host")
    ip = agent.get("ip", "unknown IP")
    desc = rule.get("description", "security alert")
    severity = cls.get("severity") or alert.get("severity") or "UNKNOWN"
    technique = cls.get("technique") or alert.get("technique") or "Not determined"
    reasoning = _as_list(cls.get("reasoning") or alert.get("reasoning"))
    actions = _as_list(cls.get("recommendedActions") or alert.get("recommended_actions"))

    status = {
        "TRUE POSITIVE": "Pending Analyst Confirmation (assessed as likely genuine)",
        "FALSE POSITIVE": "Pending Analyst Confirmation (assessed as likely benign)",
        "NEEDS INVESTIGATION": "Under Investigation",
    }[verdict]

    details = []
    if data.get("title"):
        details.append(f"- Alert detail: {data['title']}")
    details += [f"- {r}" for r in reasoning] or ["- No detailed reasoning available."]

    if not actions:
        actions = ["Analyst to review the alert and related host telemetry before any containment."]
    actions_txt = "\n".join(f"{i}. {a}" for i, a in enumerate(actions, 1))
    details_txt = "\n".join(details)

    return f"""================================================
VIGILANCE AI — INCIDENT REPORT
Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
================================================

NOTE: LLM report generator unavailable ({reason}) - basic report generated from classification data.

EXECUTIVE SUMMARY:
Wazuh rule {rule.get('id', '?')} ({desc}) fired on {host} ({ip}) at {alert.get('timestamp', 'unknown time')}. The alert was mapped to {technique} with {severity} severity. AI verdict is {verdict} (confidence {confidence}). No response action has been taken automatically; analyst review is required.

INCIDENT CLASSIFICATION:
- Severity: {severity}
- Category: {technique}
- Status: {status}
- AI Verdict: {verdict}
- AI Confidence: {confidence}

AFFECTED SYSTEMS:
- {host} ({ip})

ATTACK DETAILS:
{details_txt}

MITRE ATT&CK MAPPING:
- {technique}

CVE REFERENCES (if applicable):
- None identified in the available findings

RECOMMENDED ACTIONS (ANALYST APPROVAL REQUIRED - NONE EXECUTED):
{actions_txt}

ANALYST NOTES:
This basic report was generated without the LLM report writer. The verdict and analysis above come from the classification pipeline. Analyst confirmation is required before any action is taken.
================================================"""


# ─────────────────────────────────────────────
# 3. GEMINI CALL
# ─────────────────────────────────────────────
def _is_rate_limit_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "429" in msg or "rate limit" in msg or "resourceexhausted" in msg or "quota" in msg


_active_key_index = 0
_MAX_RETRIES_PER_KEY = 2
_RETRY_BASE_DELAY_S = 5


def _generate_via_gemini(findings: str, verdict: str, confidence: str) -> str:
    import google.generativeai as genai
    import time

    global _active_key_index

    if not GEMINI_API_KEYS:
        raise RuntimeError("GEMINI_API_KEY not set")

    prompt_text = REPORT_PROMPT_TEMPLATE.format(
        findings=findings,
        verdict=verdict,
        confidence=confidence,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )

    # Same key-rotation + retry approach as classify_with_rag.py's
    # _classify_via_gemini — without this, a single rate-limited key
    # fails the whole report immediately even when other keys in the
    # pool are free, which is why reports kept falling back to the
    # offline template while classification (which does rotate keys)
    # kept working fine.
    last_exc = None
    max_attempts = _MAX_RETRIES_PER_KEY * len(GEMINI_API_KEYS)
    for attempt in range(1, max_attempts + 1):
        try:
            genai.configure(api_key=GEMINI_API_KEYS[_active_key_index])
            model = genai.GenerativeModel(GEMINI_MODEL)
            response = model.generate_content(
                prompt_text,
                generation_config=genai.types.GenerationConfig(
                    temperature=0,
                    max_output_tokens=1200
                ),
                request_options={"timeout": GEMINI_TIMEOUT_SECONDS}
            )
            text = response.text.strip()
            if not text:
                raise RuntimeError("Gemini returned empty response")
            break
        except Exception as e:
            last_exc = e
            if _is_rate_limit_error(e):
                if _active_key_index < len(GEMINI_API_KEYS) - 1:
                    _active_key_index += 1
                    logger.warning(
                        "generate_report: key %d rate-limited, switching to key %d/%d",
                        _active_key_index, _active_key_index + 1, len(GEMINI_API_KEYS)
                    )
                    continue
                elif attempt < max_attempts:
                    time.sleep(_RETRY_BASE_DELAY_S)
                    _active_key_index = 0
                    continue
            raise
    else:
        raise last_exc

    # Step 6 guard: warn (server-side only) if the LLM still claimed a
    # completed action despite the prompt. Does not alter the report.
    hits = sorted({m.group(0).lower() for m in _BANNED_WORDING.finditer(text)})
    if hits:
        logger.warning("generate_report: LLM output contains completed-action wording: %s", hits)

    return text


# ─────────────────────────────────────────────
# 4. THE TOOL
# ─────────────────────────────────────────────
@tool
def generate_report(findings: str, verdict: str = "NEEDS INVESTIGATION", confidence: str = "MEDIUM") -> str:
    """
    Generate a structured SOC incident report from investigation findings.
    This tool should be called LAST, after all other tools have gathered
    information about the alert.

    Use this tool when you have:
    - Identified the alert details (from query_siem)
    - Mapped to MITRE techniques (from map_to_mitre or lookup_threat_intel)
    - Checked CVE severity if applicable (from check_cve)
    - Determined the AI verdict and confidence (from the classification step)
    - Gathered enough context to write a complete report

    Args:
        findings: A summary of all investigation findings gathered
                  from the other tools. Include alert details,
                  MITRE technique mappings, CVE info, and any
                  other relevant context.
                  Example: "Alert 1717000001: 847 failed SSH attempts
                  from 185.220.101.47 to web-server-prod. MITRE mapping:
                  T1110 Brute Force (High confidence). No CVE identified."
        verdict: The AI triage verdict already produced for this alert.
                 One of: TRUE POSITIVE, FALSE POSITIVE, NEEDS INVESTIGATION.
        confidence: The AI triage confidence already produced for this
                    alert. One of: HIGH, MEDIUM, LOW.

    Returns:
        A complete, structured incident report ready for SOC analyst review.
    """
    verdict = (verdict or "").strip().upper()
    confidence = (confidence or "").strip().upper()

    if verdict not in VALID_VERDICTS:
        verdict = "NEEDS INVESTIGATION"
    if confidence not in VALID_CONFIDENCE:
        confidence = "MEDIUM"

    try:
        return _generate_via_gemini(findings, verdict, confidence)

    except Exception as e:
        # Fallback: structured report without LLM (Gemini unreachable,
        # rate-limited, or misconfigured). No local Ollama fallback —
        # removed from this environment. Verdict/confidence are still
        # included since they come from the pipeline, not the LLM call.
        # The raw exception is logged, never embedded in the report.
        logger.warning("generate_report: LLM unavailable: %s", e)
        return _fallback_report(findings, verdict, confidence, _short_reason(e))


# ─────────────────────────────────────────────
# 5. TEST
#    python generate_report.py              -> live Gemini call
#    python generate_report.py --fallback   -> offline fallback path (no quota used)
# ─────────────────────────────────────────────
if __name__ == "__main__":
    if "--fallback" in sys.argv:
        print("Testing fallback report (no Gemini call)...\n")
        test_findings = (
            "Alert: {'id': '1', 'timestamp': '2026-08-30T13:22:14.433+0000', "
            "'rule': {'id': '521', 'level': 11, 'description': 'Possible kernel level rootkit', "
            "'groups': ['ossec', 'rootcheck']}, "
            "'agent': {'id': '002', 'name': 'kali', 'ip': '192.168.80.129'}, "
            "'data': {'title': \"Anomaly detected in file '/root/.cache/doc'.\"}}\n"
            "Classification: {'severity': 'HIGH', 'technique': 'T1014 - Rootkit', "
            "'reasoning': ['File hidden from stat but visible in readdir.', "
            "'Maps to T1014 - Rootkit.'], "
            "'recommendedActions': ['Perform live memory analysis.', "
            "'Inspect the file with out-of-band forensic tools.'], "
            "'verdict': 'NEEDS INVESTIGATION', 'confidence': 'MEDIUM'}"
        )
        print(_fallback_report(test_findings, "NEEDS INVESTIGATION", "MEDIUM", "rate limit or quota exceeded"))
        sys.exit(0)

    print("Testing generate_report tool...")
    print("(This calls Gemini — should take a few seconds)\n")

    test_findings = """
    Alert ID: 1717000001
    Alert: Multiple failed SSH login attempts (847 in 60 seconds)
    Source IP: 185.220.101.47 (external)
    Target: web-server-prod (10.0.1.45)
    Wazuh Rule Level: 10/15

    MITRE Mapping: T1110 - Brute Force (High confidence)
    Secondary: T1021.004 - SSH (related technique)

    CVE: No specific CVE identified for this attack pattern.

    Additional context: Source IP is a known Tor exit node.
    No successful logins detected in the same timeframe.
    """

    report = generate_report.invoke({
        "findings": test_findings,
        "verdict": "TRUE POSITIVE",
        "confidence": "HIGH"
    })
    print(report)
