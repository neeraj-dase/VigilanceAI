#!/usr/bin/env python3
"""
diagnose_retrieval_quality.py

Investigates why generic alert phrasings ("port scan detected", "SQL
injection attempt") retrieve the WRONG top MITRE technique
(T1547.010 - Port Monitors, a Windows persistence technique, instead of
T1046 - Network Service Discovery) with low similarity.

Two things this checks, in order:

  1. Does the correct technique (T1046, T1190, etc.) exist in the
     mitre_techniques collection at all, and if so, where does it rank
     for these query phrasings (top-1? top-5? not in top-10?).

  2. Does REWRITING the query before embedding — adding a bit of
     disambiguating context — change the ranking? This is a cheap,
     ingestion-free mitigation: if a longer/clearer query pulls the
     right technique to top-1, you can fix this by changing what you
     send to collection.query(), not by re-ingesting anything.

Run from wherever classify_with_rag.py's CHROMA_DB_PATH resolves (same
directory structure — this script computes the same path):

    cd ~/VigilanceAI-Autonomous_Security_survilance/agent
    python3 diagnose_retrieval_quality.py
"""

import os
from pathlib import Path

import chromadb
from chromadb.utils import embedding_functions

# Mirrors classify_with_rag.py's CHROMA_DB_PATH computation exactly —
# adjust here if your directory layout differs.
CHROMA_DB_PATH = os.path.join(
    Path(__file__).resolve().parent.parent, "chroma_db"
)

# Alert descriptions that were failing in the accuracy harness, plus the
# technique ID we EXPECT to be the correct match for each, so we can check
# whether it exists and where it ranks.
TEST_CASES = [
    {
        "raw_query": "Port scan detected from external IP",
        "expected_technique_id": "T1046",
        "expected_name_hint": "Network Service Discovery",
    },
    {
        "raw_query": "Aggressive port scan signature",
        "expected_technique_id": "T1046",
        "expected_name_hint": "Network Service Discovery",
    },
    {
        "raw_query": "UNION-based SQL injection payload observed",
        "expected_technique_id": "T1190",
        "expected_name_hint": "Exploit Public-Facing Application",
    },
    {
        "raw_query": "SQL injection attempt detected",
        "expected_technique_id": "T1190",
        "expected_name_hint": "Exploit Public-Facing Application",
    },
]

# Candidate rewrites — small, cheap additions that give the embedding model
# more disambiguating context than your current short alert descriptions.
# These do NOT touch ChromaDB ingestion; they only change what's embedded
# at QUERY time.
REWRITES = {
    "Port scan detected from external IP":
        "network reconnaissance: port scan detected from external IP address probing multiple ports",
    "Aggressive port scan signature":
        "network reconnaissance and service discovery: aggressive port scan signature probing many ports rapidly",
    "UNION-based SQL injection payload observed":
        "web application attack: UNION-based SQL injection payload observed exploiting public-facing application",
    "SQL injection attempt detected":
        "web application attack: SQL injection attempt detected exploiting public-facing application vulnerability",
}


def get_client_and_embedder():
    client = chromadb.PersistentClient(path=CHROMA_DB_PATH)
    embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(
        model_name="all-MiniLM-L6-v2"
    )
    return client, embed_fn


def check_technique_exists(collection, technique_id):
    """Direct lookup by ID (not similarity search) — confirms whether the
    expected technique is even in the collection, independent of ranking."""
    try:
        result = collection.get(ids=[technique_id], include=["metadatas", "documents"])
        if result["ids"]:
            meta = result["metadatas"][0]
            doc = result["documents"][0]
            return True, meta.get("technique_name", "?"), doc[:150]
        return False, None, None
    except Exception as e:
        return False, f"ERROR: {e}", None


def query_and_rank(collection, query_text, n=10):
    results = collection.query(
        query_texts=[query_text],
        n_results=n,
        include=["metadatas", "documents", "distances"],
    )
    ids = results.get("ids", [[]])[0]
    distances = results.get("distances", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    ranked = []
    for i, doc_id in enumerate(ids):
        similarity = max(0.0, min(1.0, 1.0 - distances[i]))
        name = metas[i].get("technique_name", "?")
        ranked.append((doc_id, name, similarity))
    return ranked


def find_rank(ranked_list, technique_id):
    for idx, (doc_id, name, sim) in enumerate(ranked_list):
        if doc_id == technique_id:
            return idx + 1, sim
    return None, None


def main():
    client, embed_fn = get_client_and_embedder()
    try:
        collection = client.get_collection(name="mitre_techniques", embedding_function=embed_fn)
    except Exception as e:
        print(f"FATAL: could not open mitre_techniques collection at {CHROMA_DB_PATH}: {e}")
        return

    print(f"Collection 'mitre_techniques' opened OK. Count: {collection.count()}\n")
    print("=" * 90)

    for case in TEST_CASES:
        query = case["raw_query"]
        expected_id = case["expected_technique_id"]

        print(f"\nQUERY: \"{query}\"")
        print(f"Expected technique: {expected_id} ({case['expected_name_hint']})")

        # 1. Does the expected technique exist in the collection at all?
        exists, name_or_err, doc_preview = check_technique_exists(collection, expected_id)
        if not exists:
            print(f"  [!] {expected_id} NOT FOUND in collection (or lookup failed: {name_or_err})")
            print(f"      -> This is an INGESTION gap, not a ranking problem. {expected_id} needs to be")
            print(f"         added to your mitre_techniques ChromaDB collection before retrieval can ever find it.")
        else:
            print(f"  [+] {expected_id} exists in collection: \"{name_or_err}\"")
            print(f"      doc preview: {doc_preview}...")

        # 2. Where does it currently rank for the raw query?
        ranked = query_and_rank(collection, query, n=10)
        rank, sim = find_rank(ranked, expected_id)
        print(f"\n  Top 5 matches for raw query:")
        for i, (doc_id, name, s) in enumerate(ranked[:5]):
            marker = "  <-- EXPECTED" if doc_id == expected_id else ""
            print(f"    #{i+1}  {doc_id:12s} sim={s:.3f}  {name}{marker}")
        if rank is None:
            print(f"  [!] {expected_id} did not appear in top 10 at all for this raw query.")
        else:
            print(f"  -> {expected_id} ranked #{rank} (similarity {sim:.3f}) on the raw query.")

        # 3. Does a rewritten query do better?
        rewrite = REWRITES.get(query)
        if rewrite:
            ranked_rw = query_and_rank(collection, rewrite, n=10)
            rank_rw, sim_rw = find_rank(ranked_rw, expected_id)
            print(f"\n  REWRITTEN query: \"{rewrite}\"")
            print(f"  Top 3 matches for rewritten query:")
            for i, (doc_id, name, s) in enumerate(ranked_rw[:3]):
                marker = "  <-- EXPECTED" if doc_id == expected_id else ""
                print(f"    #{i+1}  {doc_id:12s} sim={s:.3f}  {name}{marker}")
            if rank_rw == 1:
                print(f"  [+] Rewrite FIXES this: {expected_id} now ranks #1 (was #{rank}).")
            elif rank is not None and rank_rw is not None and rank_rw < rank:
                print(f"  [~] Rewrite HELPS but doesn't fully fix it: rank {rank} -> {rank_rw}.")
            elif rank is not None and rank_rw is not None and rank_rw >= rank:
                print(f"  [-] Rewrite does NOT help: rank {rank} -> {rank_rw}.")
            else:
                print(f"  [?] Inconclusive — check ranks manually above.")

        print("=" * 90)

    print("\n=== Summary guidance ===")
    print("If the expected techniques exist and rewrites move them to #1: fix is query-side —")
    print("expand your alert descriptions (or the query built in classify_alert_with_rag) with a")
    print("short category hint before embedding, e.g. prefix network-recon alerts with 'network")
    print("reconnaissance:' and web-attack alerts with 'web application attack:'.")
    print()
    print("If the expected techniques are MISSING from the collection: this is an ingestion gap —")
    print("re-check your MITRE ATT&CK ingestion script pulled the full technique set (697 expected")
    print("per your own docstring) and didn't silently drop T1046/T1190 or similar.")
    print()
    print("If they exist but rewrites don't help: the embedding model itself (all-MiniLM-L6-v2) may")
    print("not separate these concepts well at all phrasings — worth testing a stronger embedding")
    print("model (e.g. all-mpnet-base-v2) as a controlled comparison, not a blind swap.")


if __name__ == "__main__":
    main()
