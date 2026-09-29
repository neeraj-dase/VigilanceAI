#!/usr/bin/env python3
"""
test_hybrid_retrieval.py

The pure query-rewrite approach failed: T1046 never appears in top 10 for
port-scan phrasings, and T1190 only reaches rank 2 for SQL injection even
with heavy rewriting. Root cause: your MITRE documents are long (tactics,
platforms, full description) while alert descriptions are one short
sentence — cosine similarity over the WHOLE document dilutes the signal
toward incidental word overlap rather than the core concept.

This tests a HYBRID fix: pull a wider semantic candidate pool (top 20
instead of top 3), then RE-RANK those candidates by lexical overlap
between the alert description and just the technique's NAME (short,
precise — "Network Service Discovery" vs "Port Monitors"), combined with
the original similarity score. No re-ingestion, no model swap — just a
smarter ranking step on top of what you already have.

Run:
    cd ~/VigilanceAI-Autonomous_Security_survilance/agent
    python3 test_hybrid_retrieval.py
"""

import os
import re
from pathlib import Path

import chromadb
from chromadb.utils import embedding_functions

CHROMA_DB_PATH = os.path.join(
    Path(__file__).resolve().parent.parent, "chroma_db"
)

TEST_CASES = [
    ("Port scan detected from external IP", "T1046"),
    ("Aggressive port scan signature", "T1046"),
    ("UNION-based SQL injection payload observed", "T1190"),
    ("SQL injection attempt detected", "T1190"),
]

STOPWORDS = {"a", "an", "the", "of", "for", "and", "or", "to", "in", "on", "detected",
             "attempt", "observed", "signature", "activity", "payload"}


def tokenize(text):
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {w for w in words if w not in STOPWORDS and len(w) > 2}


def keyword_overlap_score(query_text, technique_name):
    q_tokens = tokenize(query_text)
    n_tokens = tokenize(technique_name)
    if not q_tokens or not n_tokens:
        return 0.0
    overlap = q_tokens & n_tokens
    # Jaccard-style: overlap relative to the smaller set (technique names are
    # short, so this rewards exact/near-exact concept matches strongly).
    return len(overlap) / min(len(q_tokens), len(n_tokens))


def hybrid_rerank(collection, query_text, n_candidates=20, semantic_weight=0.5, keyword_weight=0.5):
    results = collection.query(
        query_texts=[query_text],
        n_results=n_candidates,
        include=["metadatas", "distances"],
    )
    ids = results.get("ids", [[]])[0]
    distances = results.get("distances", [[]])[0]
    metas = results.get("metadatas", [[]])[0]

    candidates = []
    for i, doc_id in enumerate(ids):
        semantic_sim = max(0.0, min(1.0, 1.0 - distances[i]))
        technique_name = metas[i].get("technique_name", "")
        kw_score = keyword_overlap_score(query_text, technique_name)
        combined = semantic_weight * semantic_sim + keyword_weight * kw_score
        candidates.append((doc_id, technique_name, semantic_sim, kw_score, combined))

    candidates.sort(key=lambda c: c[4], reverse=True)
    return candidates


def main():
    client = chromadb.PersistentClient(path=CHROMA_DB_PATH)
    embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(model_name="all-MiniLM-L6-v2")
    collection = client.get_collection(name="mitre_techniques", embedding_function=embed_fn)

    print(f"Testing hybrid rerank (50/50 semantic+keyword) against {len(TEST_CASES)} known-failing queries.\n")

    fixed, improved, still_broken = 0, 0, 0

    for query, expected_id in TEST_CASES:
        print("=" * 90)
        print(f"QUERY: \"{query}\"  (expecting {expected_id})")

        ranked = hybrid_rerank(collection, query)
        rank = next((i + 1 for i, c in enumerate(ranked) if c[0] == expected_id), None)

        print("  Top 5 after hybrid re-rank:")
        for i, (doc_id, name, sem, kw, combined) in enumerate(ranked[:5]):
            marker = "  <-- EXPECTED" if doc_id == expected_id else ""
            print(f"    #{i+1}  {doc_id:12s} sem={sem:.3f} kw={kw:.3f} combined={combined:.3f}  {name}{marker}")

        if rank == 1:
            print(f"  [+] FIXED: {expected_id} now ranks #1.")
            fixed += 1
        elif rank is not None and rank <= 3:
            print(f"  [~] IMPROVED: {expected_id} ranks #{rank} (usable as top-3, not top-1).")
            improved += 1
        else:
            print(f"  [-] STILL BROKEN: {expected_id} ranks {rank or 'not in top 20'}.")
            still_broken += 1

    print("=" * 90)
    print(f"\nSummary: {fixed}/{len(TEST_CASES)} fixed to #1, {improved}/{len(TEST_CASES)} improved to top-3, "
          f"{still_broken}/{len(TEST_CASES)} still broken.")

    if fixed + improved == len(TEST_CASES):
        print("\nHybrid re-ranking looks viable. Next step: wire this into get_multi_source_context()'s")
        print("mitre_techniques query (pull n_results=15-20 candidates instead of 3, rerank by this")
        print("combined score, take the new #1 as top_technique). This changes classify_with_rag.py's")
        print("retrieval step, not your ChromaDB data — safe to test on the dev split before committing.")
    else:
        print("\nHybrid re-ranking doesn't fully solve this either. At that point the more reliable fix")
        print("is improving what gets embedded, not how it's queried — e.g. also embedding just the")
        print("technique NAME as its own short document per technique (separate from the full")
        print("description), so short queries match against short documents instead of long ones.")


if __name__ == "__main__":
    main()
