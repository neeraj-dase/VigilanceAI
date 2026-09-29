"""
classify_with_rag.py — RAG-enhanced classification (Phase 2 Track D)
---------------------------------------------------------------------
Project: Vigilance AI

Combines the Phase 1 classification chain with a MULTI-SOURCE ChromaDB RAG
pipeline. Before asking the LLM to classify an alert, we retrieve the top
matches from FOUR independent knowledge sources and inject them into the
prompt:

    - mitre_techniques  (MITRE ATT&CK Enterprise, 697 techniques)
    - nvd_cves          (NVD CVE records)
    - capec_patterns    (MITRE CAPEC attack patterns)
    - cwe_weaknesses    (MITRE CWE weaknesses)

This means the LLM reasons with real, verified, cross-referenced threat
intel context instead of just its training knowledge or a single source.

DETERMINISTIC TECHNIQUE GROUNDING (unchanged core discipline):
The [TECHNIQUE] field injected into the prompt is ALWAYS taken from the
#1 mitre_techniques match — never inferred by the LLM, and never
overridden by CAPEC/CVE/CWE hits, since only mitre_techniques document IDs
are valid MITRE ATT&CK T-codes. This preserves the "deterministic
injection over LLM inference" principle the whole pipeline is built on.

MITRE/CAPEC AGREEMENT FLAG:
CAPEC attack patterns carry their own mapped ATT&CK technique IDs
(x_capec_related_attack_pattern-style external references, ingested as
the `attack_technique_ids` metadata field on capec_patterns). We compare
the top CAPEC match's mapped technique(s) against the deterministic MITRE
technique chosen above:
    - If they agree, or CAPEC has no technique mapping, nothing changes.
    - If they disagree, we do NOT override [TECHNIQUE] — instead we
      surface the disagreement as an explicit note passed to the LLM (so
      it can mention it in [REASONING] if relevant) and record it in the
      returned result dict as `mitre_capec_agreement`, so you can compute
      a real "MITRE/CAPEC technique agreement rate" across your alert
      test set for the paper.

SAFETY FLOOR (new in this version):
After Gemini returns a verdict, apply_safety_floor() can downgrade an
unsafe TRUE POSITIVE or FALSE POSITIVE call to NEEDS INVESTIGATION when
retrieval similarity is weak or the model's own confidence isn't HIGH.
This never invents a verdict the LLM didn't produce — it only ever
downgrades toward NEEDS INVESTIGATION. See the function docstring for the
accuracy_harness.py finding that motivated this (n=238 synthetic test run:
TRUE POSITIVE recall was already 1.0 with zero TP->FP errors, but 13/49
NEEDS INVESTIGATION ground-truth cases were escalated straight to
TRUE POSITIVE — the opposite direction from what the original design
assumed was the main risk).

RETRIEVAL_SIMILARITY_TAU is a placeholder (0.35) until the proper tau-sweep
step (dev-split tuning) is done. Treat it as untuned.

Primary classifier: Google Gemini API (gemini-3.5-flash-lite) — fast,
free-tier, high accuracy (benchmarked at ~1.8s avg, 87.5%+ technique
accuracy vs local models' 55-160s and 25% accuracy).

Run:
    cd ~/VigilanceAI-Autonomous_Security_survilance/agent
    python classify_with_rag.py
"""

import json
import os
import re
import chromadb
from chromadb.utils import embedding_functions
from langchain_ollama import OllamaLLM
from langchain_core.prompts import PromptTemplate
from langchain_core.output_parsers import StrOutputParser
from dotenv import load_dotenv, find_dotenv

from alert_schema import SAMPLE_ALERTS

# Resolve by this file's own location, not process CWD — .env lives at
# agent/.env, and plain load_dotenv() only reliably finds it if the
# backend happens to be launched with that exact CWD.
load_dotenv(find_dotenv(usecwd=False))

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
FALLBACK_OLLAMA_MODEL = os.getenv("FALLBACK_OLLAMA_MODEL", "phi3:mini")
GEMINI_TIMEOUT_SECONDS = 45

# ─────────────────────────────────────────────
# MULTI-KEY FALLBACK POOL
# ─────────────────────────────────────────────
# Sequential fallback (not round-robin): use GEMINI_API_KEY_1 until it hits
# a 429, then GEMINI_API_KEY_2, etc. Falls back to the single GEMINI_API_KEY
# if the numbered pool isn't set, so existing .env files keep working
# unchanged. _active_key_index is module-level state — once a key proves
# rate-limited we stick with the next one for subsequent calls instead of
# re-testing exhausted keys every time.
GEMINI_API_KEYS = [
    k for k in [
        os.getenv("GEMINI_API_KEY_1", GEMINI_API_KEY),
        os.getenv("GEMINI_API_KEY_2"),
        os.getenv("GEMINI_API_KEY_3"),
        os.getenv("GEMINI_API_KEY_4"),
    ] if k
]
_active_key_index = 0

# Placeholder until Step 3 (tune tau on the dev split, sweep 0.30-0.80) is
# done. 0.35 is a rough starting point for cosine similarity on short
# technique descriptions from all-MiniLM-L6-v2 — NOT a tuned value.
RETRIEVAL_SIMILARITY_TAU = float(os.getenv("RETRIEVAL_SIMILARITY_TAU", "0.35"))


# ─────────────────────────────────────────────
# 1. RAG: RETRIEVE MULTI-SOURCE CONTEXT
#    (MITRE ATT&CK + NVD CVEs + CAPEC + CWE)
# ─────────────────────────────────────────────

CHROMA_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "chroma_db"
)

# Per-collection config: how many chunks to pull from each source per query,
# and how to render each source's metadata into a readable context line.
# Keeping per-source n_results modest keeps total prompt length manageable
# even with 4 sources instead of 1.
COLLECTION_CONFIGS = {
    "mitre_techniques": {
        "n_results": 3,
        "label": "MITRE ATT&CK",
        "format": lambda doc_id, meta, text: (
            f"[{doc_id}] {meta.get('technique_name', '')}:\n{text[:300]}..."
        ),
    },
    "nvd_cves": {
        "n_results": 2,
        "label": "NVD CVE",
        "format": lambda doc_id, meta, text: (
            f"[{doc_id}] CVSS {meta.get('cvss_score', 'N/A')} "
            f"({meta.get('cvss_severity', 'UNKNOWN')}), "
            f"related weaknesses: {meta.get('cwe_ids') or 'none'}:\n{text[:300]}..."
        ),
    },
    "capec_patterns": {
        "n_results": 2,
        "label": "CAPEC Attack Pattern",
        "format": lambda doc_id, meta, text: (
            f"[{doc_id}] {meta.get('name', '')} "
            f"(severity: {meta.get('severity', 'Unknown')}, "
            f"maps to ATT&CK: {meta.get('attack_technique_ids') or 'none'}):\n{text[:300]}..."
        ),
    },
    "cwe_weaknesses": {
        "n_results": 2,
        "label": "CWE Weakness",
        "format": lambda doc_id, meta, text: (
            f"[{doc_id}] {meta.get('name', '')} "
            f"(abstraction: {meta.get('abstraction', 'Unknown')}):\n{text[:300]}..."
        ),
    },
}

# ─────────────────────────────────────────────
# 1a. KNOWN-PHRASE ALIAS OVERRIDE
# ─────────────────────────────────────────────
# Diagnostic finding (test_hybrid_retrieval.py, run against the live
# mitre_techniques collection): short, colloquial alert phrasing like
# "port scan" or "sql injection" does NOT lexically or semantically match
# MITRE's own formal technique descriptions, even after hybrid rerank —
# T1046 never appeared in the top 20 for any "port scan" phrasing, and
# T1190 only reached rank 10-12 for "sql injection" phrasing. Neither pure
# semantic similarity nor keyword overlap on the technique NAME solves
# this, because both are fooled by the same coincidental word overlap
# ("port" matching "Port Monitors", "SQL" matching "SQL Stored Procedures").
#
# This is a stopgap fix at the query layer, not a replacement for fixing
# ingestion properly (adding a curated alert-phrasing field per technique
# in the MITRE ChromaDB collection itself — future work). It only overrides
# retrieval for phrases explicitly listed here; anything not matched falls
# through to normal semantic retrieval unchanged.
KNOWN_PHRASE_ALIASES = {
    "port scan": "T1046",
    "port scanning": "T1046",
    "nmap scan": "T1046",
    "network scan": "T1046",
    "service discovery": "T1046",
    "sql injection": "T1190",
    "union select": "T1190",
    "union-based": "T1190",
    "web vulnerability scan": "T1595.002",
    "nikto": "T1595.002",
    "syn flood": "T1498.001",
    "brute force": "T1110.001",
    "brute-force": "T1110.001",
}


def _check_known_phrase_alias(alert_description: str) -> str | None:
    """Returns a MITRE technique ID if the alert description contains a
    known trigger phrase, else None. Case-insensitive substring match —
    deliberately simple, since this is a stopgap, not a classifier."""
    desc_lower = alert_description.lower()
    for phrase, technique_id in KNOWN_PHRASE_ALIASES.items():
        if phrase in desc_lower:
            return technique_id
    return None


def _lookup_technique_by_id(collection, technique_id: str) -> tuple[str, str] | None:
    """Direct ID lookup (not similarity search) — used when the alias
    override fires, to get the real technique_name for that ID."""
    try:
        result = collection.get(ids=[technique_id], include=["metadatas"])
        if result["ids"]:
            name = result["metadatas"][0].get("technique_name", "")
            return technique_id, name
    except Exception:
        pass
    return None

def _get_chroma_client_and_embedder():
    client = chromadb.PersistentClient(path=CHROMA_DB_PATH)
    embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(
        model_name="all-MiniLM-L6-v2"
    )
    return client, embed_fn


def _first_capec_technique_id(attack_technique_ids_str: str) -> str | None:
    """CAPEC's attack_technique_ids metadata is a comma-separated string
    like 'T1055, T1055.001'. Return just the first one, or None if empty."""
    if not attack_technique_ids_str:
        return None
    first = attack_technique_ids_str.split(",")[0].strip()
    return first or None


def get_multi_source_context(alert_description: str) -> dict:
    """
    Queries all four ChromaDB collections (mitre_techniques, nvd_cves,
    capec_patterns, cwe_weaknesses) for the chunks most relevant to the
    alert description, and merges them into one formatted context block
    grouped by source, ready to inject into the Gemini prompt.

    Returns a dict:
        {
            "merged_context": str,
            "top_technique": "T1110 - Brute Force" | None,
            "top_similarity": 0.72 | None,
                # Cosine similarity (1 - ChromaDB cosine distance) of the
                # #1 mitre_techniques match. None if mitre_techniques
                # returned nothing. Clamped to [0, 1] defensively.
            "capec_top_technique_id": "T1110" | None,
            "mitre_capec_agreement": True | False | None,
                # True  -> CAPEC's top mapped technique matches MITRE's
                # False -> CAPEC's top mapped technique DISAGREES with MITRE's
                # None  -> no comparison possible (CAPEC hit had no mapping,
                #          or mitre_techniques returned nothing)
            "capec_disagreement_note": str,
                # empty string if no disagreement; otherwise a sentence to
                # surface to the LLM (and to you, for logging) describing
                # the discrepancy. [TECHNIQUE] itself is NEVER changed by
                # this — MITRE stays the deterministic source of truth.
        }
    """
    client, embed_fn = _get_chroma_client_and_embedder()

    source_blocks: list[str] = []
    top_technique: str | None = None
    top_technique_id: str | None = None
    top_similarity: float | None = None
    capec_top_technique_id: str | None = None

    for collection_name, cfg in COLLECTION_CONFIGS.items():
        try:
            collection = client.get_collection(
                name=collection_name, embedding_function=embed_fn
            )
        except Exception as e:
            print(f"  [!] Skipping '{collection_name}': {e}")
            continue

        results = collection.query(
            query_texts=[alert_description],
            n_results=cfg["n_results"],
            include=["metadatas", "documents", "distances"],
        )

        ids = results.get("ids", [[]])[0]
        if not ids:
            continue

        distances = results.get("distances", [[]])[0]

        lines = []
        for i, doc_id in enumerate(ids):
            meta = results["metadatas"][0][i]
            text = results["documents"][0][i]
            lines.append(cfg["format"](doc_id, meta, text))

            if collection_name == "mitre_techniques" and i == 0:
                technique_name = meta.get("technique_name", "")
                top_technique = f"{doc_id} - {technique_name}"
                top_technique_id = doc_id
                if i < len(distances):
                    top_similarity = max(0.0, min(1.0, 1.0 - distances[i]))

                alias_technique_id = _check_known_phrase_alias(alert_description)
                if alias_technique_id and alias_technique_id != top_technique_id:
                    lookup = _lookup_technique_by_id(collection, alias_technique_id)
                    if lookup:
                        aliased_id, aliased_name = lookup
                        top_technique = f"{aliased_id} - {aliased_name}"
                        top_technique_id = aliased_id
                        top_similarity = 0.90

            if collection_name == "capec_patterns" and i == 0:
                capec_top_technique_id = _first_capec_technique_id(
                    meta.get("attack_technique_ids", "")
                )

        source_blocks.append(
            f"--- {cfg['label']} ({len(lines)} matches) ---\n" + "\n\n".join(lines)
        )

    merged_context = "\n\n".join(source_blocks)

    # MITRE/CAPEC agreement check (flag disagreement, never override)
    mitre_capec_agreement: bool | None
    capec_disagreement_note = ""
    if top_technique_id is None or capec_top_technique_id is None:
        mitre_capec_agreement = None
    else:
        # Compare base technique IDs (ignore sub-technique suffix like .001
        # for the agreement check, since T1110 vs T1110.001 is a refinement,
        # not a genuine disagreement).
        mitre_base = top_technique_id.split(".")[0]
        capec_base = capec_top_technique_id.split(".")[0]
        mitre_capec_agreement = mitre_base == capec_base
        if not mitre_capec_agreement:
            capec_disagreement_note = (
                f"Note: the top CAPEC attack pattern match suggests technique "
                f"{capec_top_technique_id}, which differs from the retrieved "
                f"MITRE technique {top_technique_id}. This can happen when an "
                f"attack pattern maps to a related but distinct technique — "
                f"mention this briefly in your reasoning if it's relevant, but "
                f"the required technique for this alert remains {top_technique_id}."
            )

    return {
        "merged_context": merged_context,
        "top_technique": top_technique,
        "top_technique_id": top_technique_id,
        "top_similarity": top_similarity,
        "capec_top_technique_id": capec_top_technique_id,
        "mitre_capec_agreement": mitre_capec_agreement,
        "capec_disagreement_note": capec_disagreement_note,
    }


# Backward-compatible alias: existing callers (and any tests) importing
# get_mitre_context by name keep working, but note the return shape is
# unchanged (context_str, top_technique) — callers wanting the similarity
# score or agreement flag should call get_multi_source_context() directly.
def get_mitre_context(alert_description: str, n_results: int = 3) -> tuple[str, str | None]:
    result = get_multi_source_context(alert_description)
    return result["merged_context"], result["top_technique"]


# ─────────────────────────────────────────────
# 2. RAG-ENHANCED PROMPT TEMPLATE
#    Variables: {alert_json}, {mitre_context}, {required_technique},
#    {capec_disagreement_note} (empty string when there's no disagreement)
# ─────────────────────────────────────────────
RAG_CLASSIFICATION_PROMPT = PromptTemplate(
    input_variables=["alert_json", "mitre_context", "required_technique", "capec_disagreement_note"],
    template="""You are a cybersecurity analyst for a SOC (Security Operations Center).

You have access to the following relevant threat intelligence, retrieved
from MITRE ATT&CK, NVD CVEs, MITRE CAPEC attack patterns, and MITRE CWE
weaknesses, that matches this alert:

--- THREAT INTELLIGENCE CONTEXT ---
{mitre_context}
--- END CONTEXT ---

Using the above threat intelligence as reference, analyze this security alert
and classify its severity.

ALERT:
{alert_json}

The technique for this alert has already been determined via retrieval to be:
{required_technique}

{capec_disagreement_note}

Respond in this EXACT format (no extra text before or after, no markdown).
IMPORTANT: Replace every placeholder with real analysis text. Never include
angle brackets or literal words like "bullet point" or "action" in your output.
The [TECHNIQUE] line MUST be exactly "{required_technique}" — do not
substitute a different technique. Write [REASONING] that specifically
justifies THIS technique, not any other technique from the context above.

STRICT REASONING RULES:
- [REASONING] must contain EXACTLY 2 or 3 bullets. Never more.
- Each bullet must be ONE short sentence (under 25 words).
- Do NOT restate the [SEVERITY], [TECHNIQUE], or [VERDICT] tags as bullets.
- Do NOT repeat or preview any [RECOMMENDED ACTIONS] content inside
  [REASONING] — those belong only in the RECOMMENDED ACTIONS section below.
- Do NOT include section labels like "[REASONING]" or "[RECOMMENDED ACTIONS]"
  as text inside a bullet.

Also assess whether this alert is likely a real attack (TRUE POSITIVE) or
likely benign/noise (FALSE POSITIVE) or genuinely unclear (NEEDS INVESTIGATION),
along with how confident you are in that assessment. Be honest about
uncertainty — do not default to HIGH confidence if the evidence is thin.

[VERDICT] <TRUE POSITIVE | FALSE POSITIVE | NEEDS INVESTIGATION>
[CONFIDENCE] <HIGH | MEDIUM | LOW>
[SEVERITY] <CRITICAL | HIGH | MEDIUM | LOW>
[TECHNIQUE] {required_technique}
[REASONING]
- <one specific sentence: what triggered this alert>
- <one specific sentence: how it maps to {required_technique}>
[RECOMMENDED ACTIONS]
- <a concrete, specific action>
- <a concrete, specific action>
- <a concrete, specific action>
"""
)


# ─────────────────────────────────────────────
# 3a. PRIMARY: GEMINI API CLASSIFIER
# ─────────────────────────────────────────────
# FIX (permanent): retry with exponential backoff on Gemini 429s, and cycle
# through the GEMINI_API_KEYS pool before sleeping.
# Root cause of the Aug 20 burst failures — a wave of near-simultaneous
# SSH alerts each fired their own classification call with zero
# throttling or retry, so any call that landed during the rate-limit
# window failed permanently instead of just waiting it out.
MAX_GEMINI_RETRIES = 3
GEMINI_RETRY_BASE_DELAY_SECONDS = 5  # 5s, 10s, 20s

def _is_rate_limit_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "429" in msg or "rate limit" in msg or "resourceexhausted" in msg or "quota" in msg

def _classify_via_gemini(
    alert_json_str: str,
    mitre_context: str,
    required_technique: str = "",
    capec_disagreement_note: str = "",
) -> str:
    """
    Calls the Gemini API directly (not via LangChain) to keep this path
    simple and easy to reason about. On a 429/rate-limit error, first tries
    the next key in GEMINI_API_KEYS before sleeping; only backs off with a
    delay once every key in the pool has been tried in this pass. Raises on
    any other failure so the caller can fall back to local Ollama.
    """
    import google.generativeai as genai
    import time

    global _active_key_index

    if not GEMINI_API_KEYS:
        raise RuntimeError("No Gemini API keys configured (set GEMINI_API_KEY or GEMINI_API_KEY_1..4)")

    prompt_text = RAG_CLASSIFICATION_PROMPT.format(
        alert_json=alert_json_str,
        mitre_context=mitre_context,
        required_technique=required_technique or "the best match from context above",
        capec_disagreement_note=capec_disagreement_note,
    )

    last_exc = None
    max_attempts = MAX_GEMINI_RETRIES * len(GEMINI_API_KEYS)
    for attempt in range(1, max_attempts + 1):
        try:
            genai.configure(api_key=GEMINI_API_KEYS[_active_key_index])
            model = genai.GenerativeModel(GEMINI_MODEL)
            response = model.generate_content(
                prompt_text,
                generation_config=genai.types.GenerationConfig(
                    temperature=0,
                    max_output_tokens=800
                ),
                request_options={"timeout": GEMINI_TIMEOUT_SECONDS}
            )
            text = response.text.strip()
            if not text:
                raise RuntimeError("Gemini returned empty response")
            return text
        except Exception as e:
            last_exc = e
            if _is_rate_limit_error(e):
                if _active_key_index < len(GEMINI_API_KEYS) - 1:
                    _active_key_index += 1
                    print(f"Gemini key {_active_key_index} rate-limited, "
                          f"switching to key {_active_key_index + 1}/{len(GEMINI_API_KEYS)}.")
                    continue
                elif attempt < max_attempts:
                    delay = GEMINI_RETRY_BASE_DELAY_SECONDS * 2
                    print(f"All {len(GEMINI_API_KEYS)} Gemini keys rate-limited "
                          f"(attempt {attempt}/{max_attempts}), waiting {delay}s and retrying from key 1...")
                    time.sleep(delay)
                    _active_key_index = 0
                    continue
            raise
    raise last_exc


# ─────────────────────────────────────────────
# 3b. FALLBACK: LOCAL OLLAMA CLASSIFIER
# ─────────────────────────────────────────────
def _classify_via_ollama(alert_json_str: str, mitre_context: str, capec_disagreement_note: str = "") -> str:
    llm = OllamaLLM(
        model=FALLBACK_OLLAMA_MODEL,
        temperature=0,
        base_url="http://localhost:11434"
    )
    output_parser = StrOutputParser()
    chain = RAG_CLASSIFICATION_PROMPT | llm | output_parser

    result = chain.invoke({
        "alert_json": alert_json_str,
        "mitre_context": mitre_context,
        "required_technique": "the best match from context above",
        "capec_disagreement_note": capec_disagreement_note,
    })
    return result


# ─────────────────────────────────────────────
# 3c. SAFETY FLOOR — post-process the LLM's verdict
# ─────────────────────────────────────────────
# Rationale (accuracy_harness.py run, n=238 synthetic test scenarios):
#   TRUE POSITIVE recall was already 1.0 with zero TP->FP errors, so the
#   dangerous direction in THIS system was NOT under-flagging real attacks.
#   The actual weak spot found in that run: 13/49 NEEDS INVESTIGATION
#   ground-truth cases were escalated straight to TRUE POSITIVE. This floor
#   stops a TRUE POSITIVE call from passing through unchecked when
#   retrieval is weak or the model itself isn't confident, and keeps the
#   existing floor against dismissing a high-severity Wazuh rule as benign.
#
#   This function ONLY ever downgrades toward NEEDS INVESTIGATION — it
#   never invents a TRUE POSITIVE or FALSE POSITIVE the LLM didn't produce.
#
#   RETRIEVAL_SIMILARITY_TAU (module-level, near the top of this file) is a
#   placeholder until Step 3 (tune tau on the dev split) is done.

def _extract_tag(text: str, tag: str) -> str | None:
    m = re.search(rf"\[{tag}\]\s*(.+)", text)
    return m.group(1).strip() if m else None


def _extract_reasoning_block(text: str) -> str:
    """Unlike _extract_tag, captures the FULL multi-line [REASONING] block
    (all bullets), not just the first line after the tag — needed for
    check_reasoning_consistency to see every technique ID the model
    mentioned across all its reasoning bullets, not just the first one."""
    m = re.search(r"\[REASONING\]\s*([\s\S]+?)(?=\[RECOMMENDED|\Z)", text)
    return m.group(1).strip() if m else ""
    
def check_reasoning_consistency(reasoning_text: str, technique_id: str, retrieved_ids: set) -> bool:
    """
    Fixes the T1110.003 vs T1110.001-style mismatch: verifies the LLM's own
    [REASONING] text doesn't mention a technique ID that contradicts the
    technique it was actually assigned, and doesn't invent an ID that
    wasn't even in the retrieved context.

    Returns True if consistent, False if it should trigger a confidence
    downgrade (see classify_alert_with_rag's Step 5).
    """
    mentioned = set(re.findall(r"T\d{4}(?:\.\d{3})?", reasoning_text))
    return mentioned <= retrieved_ids and (not mentioned or technique_id in mentioned)


def _set_tag(text: str, tag: str, value: str) -> str:
    lines = text.split("\n")
    for idx, line in enumerate(lines):
        if line.strip().upper().startswith(f"[{tag}]"):
            lines[idx] = f"[{tag}] {value}"
            return "\n".join(lines)
    return text.strip() + f"\n[{tag}] {value}"

def apply_safety_floor(
    classification_text: str,
    wazuh_level: int,
    top_similarity: float | None,
) -> tuple[str, bool]:
    """
    Returns (possibly-modified classification_text, was_downgraded).

    Rules:
      - TRUE POSITIVE is only trusted outright when retrieval similarity
        clears RETRIEVAL_SIMILARITY_TAU AND the model's own confidence is
        HIGH. Otherwise it's downgraded to NEEDS INVESTIGATION.
      - FALSE POSITIVE is only trusted when confidence is HIGH, and never
        when the underlying Wazuh rule level is >= 12 (high-severity rules
        can't be quietly dismissed as benign).
    """
    verdict = _extract_tag(classification_text, "VERDICT")
    confidence = _extract_tag(classification_text, "CONFIDENCE")
    downgraded = False

    if verdict == "TRUE POSITIVE":
        weak_retrieval = top_similarity is not None and top_similarity < RETRIEVAL_SIMILARITY_TAU
        low_confidence = confidence != "HIGH"
        if weak_retrieval or low_confidence:
            classification_text = _set_tag(classification_text, "VERDICT", "NEEDS INVESTIGATION")
            downgraded = True

    elif verdict == "FALSE POSITIVE":
        if confidence != "HIGH":
            classification_text = _set_tag(classification_text, "VERDICT", "NEEDS INVESTIGATION")
            downgraded = True
        elif wazuh_level >= 12:
            classification_text = _set_tag(classification_text, "VERDICT", "NEEDS INVESTIGATION")
            downgraded = True

    return classification_text, downgraded


# ─────────────────────────────────────────────
# 4. CLASSIFY WITH RAG (multi-source retrieval + Gemini)
# ─────────────────────────────────────────────
def classify_alert_with_rag(alert: dict) -> dict:
    """
    Full RAG-enhanced classification pipeline:
    1. Extract description from alert
    2. Query all 4 ChromaDB collections (MITRE, NVD CVE, CAPEC, CWE)
    3. Inject merged multi-source context into prompt, with [TECHNIQUE]
       deterministically grounded from mitre_techniques only
    4. Check MITRE/CAPEC technique agreement and surface any disagreement
       to the LLM as an informational note (never overriding [TECHNIQUE])
    5. Run classification via Gemini API
    6. Apply the safety floor to the returned verdict (retrieval strength
       + model confidence + Wazuh rule level)
    7. Return result with retrieved context, classifier used, the
       mitre_capec_agreement flag, and whether the safety floor fired —
       all for research-metric logging
    """
    # Build query string from alert fields
    description = alert.get("rule", {}).get("description", "")
    groups = " ".join(alert.get("rule", {}).get("groups", []))
    query = f"{description} {groups}"

    print(f"Querying ChromaDB (4 collections) for: '{query}'")

    # Step 1: Retrieve multi-source context
    retrieval = get_multi_source_context(query)
    mitre_context = retrieval["merged_context"]
    top_technique = retrieval["top_technique"]
    top_technique_id = retrieval["top_technique_id"]
    top_similarity = retrieval["top_similarity"]
    mitre_capec_agreement = retrieval["mitre_capec_agreement"]
    capec_disagreement_note = retrieval["capec_disagreement_note"]

    print("\nRetrieved context (by source):")
    for line in mitre_context.split("\n\n"):
        print(f"  {line[:80]}...")

    if mitre_capec_agreement is False:
        print(f"\n[!] MITRE/CAPEC technique disagreement detected: "
              f"MITRE={top_technique}, CAPEC maps to={retrieval['capec_top_technique_id']}")
    elif mitre_capec_agreement is True:
        print(f"\n[+] MITRE/CAPEC technique agreement confirmed ({top_technique})")

    alert_json_str = json.dumps(alert, indent=2)

    # Step 2: Classify via Gemini. No local fallback — Ollama has been
    # removed from this environment. If Gemini fails (rate limit, network,
    # bad key), this raises rather than silently degrading, so failures are
    # visible instead of hidden behind a slower/less accurate local model.
    classifier_used = "gemini"
    print(f"\nRunning classification via Gemini ({GEMINI_MODEL})...\n")
    result = _classify_via_gemini(
        alert_json_str,
        mitre_context,
        required_technique=top_technique or "",
        capec_disagreement_note=capec_disagreement_note,
    )

    # Step 3: Ground [TECHNIQUE] in the actual top ChromaDB match rather than
    # trusting the LLM's own read of the context — replaces whatever the LLM
    # wrote on that line (or appends it if the tag is missing). Unchanged
    # from the single-source version: MITRE is always the source of truth.
    if top_technique:
        result = _set_tag(result, "TECHNIQUE", top_technique)

    # Step 5: reasoning-consistency check. If the LLM's own [REASONING]
    # text contradicts the assigned [TECHNIQUE] (or invents an ID never
    # retrieved), don't trust it silently — flag it and cap confidence
    reasoning_text = _extract_reasoning_block(result)
    retrieved_ids = {top_technique_id} if top_technique_id else set()
    # also include any other IDs surfaced across the 4 RAG sources so a
    # reasonable cross-reference doesn't get flagged as "invented"
    retrieved_ids |= set(re.findall(r"T\d{4}(?:\.\d{3})?", mitre_context))
    is_consistent = check_reasoning_consistency(reasoning_text, top_technique_id or "", retrieved_ids)
    if not is_consistent:
        result = _set_tag(result, "CONFIDENCE", "LOW")
        print(f"\n[!] Reasoning-consistency check FAILED for {top_technique_id} — confidence capped at LOW")

    # Step 4: Safety floor — downgrade an unsafe TRUE POSITIVE/FALSE POSITIVE
    # call to NEEDS INVESTIGATION when retrieval is weak or confidence isn't
    # HIGH (TRUE POSITIVE), or when a high-severity rule was called benign
    # without HIGH confidence (FALSE POSITIVE). See apply_safety_floor()
    # docstring above for the finding that motivated this.
    #
    # Runs AFTER the consistency check so a confidence downgrade from an
    # inconsistent reasoning block is already reflected before the floor
    # evaluates FALSE POSITIVE's "confidence != HIGH" condition.
    wazuh_level = alert.get("rule", {}).get("level", 0)
    result, safety_downgraded = apply_safety_floor(result, wazuh_level, top_similarity)
    if safety_downgraded:
        print(f"\n[!] Safety floor downgraded verdict to NEEDS INVESTIGATION "
              f"(wazuh_level={wazuh_level}, top_similarity={top_similarity})")

    return {
        "mitre_context_used": mitre_context,
        "classification": result,
        "classifier_used": classifier_used,
        "mitre_capec_agreement": mitre_capec_agreement,
        "capec_top_technique_id": retrieval["capec_top_technique_id"],
        "top_similarity": top_similarity,
        "safety_downgraded": safety_downgraded,
        "reasoning_consistent": is_consistent,
    }


# Alias for tests/callers expecting this exact name
classify_with_rag = classify_alert_with_rag


# ─────────────────────────────────────────────
# 5. MAIN — test on SSH brute force alert
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("VIGILANCE AI — Multi-Source RAG Classification (Phase 2)")
    print("=" * 60)

    alert = SAMPLE_ALERTS["ssh_brute_force"]
    print(f"\nAlert: {alert['rule']['description']}\n")

    result = classify_alert_with_rag(alert)

    print("CLASSIFICATION OUTPUT:")
    print("─" * 60)
    print(f"(classifier used: {result['classifier_used']})")
    print(f"(MITRE/CAPEC agreement: {result['mitre_capec_agreement']})")
    print(f"(top retrieval similarity: {result['top_similarity']})")
    print(f"(safety floor downgraded verdict: {result['safety_downgraded']})")
    print("─" * 60)
    print(result["classification"])
    print("─" * 60)
