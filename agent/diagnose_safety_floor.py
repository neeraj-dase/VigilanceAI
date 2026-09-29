#!/usr/bin/env python3
"""
diagnose_safety_floor.py

Analyzes harness_results.json to characterize BOTH failure directions:

  1. NEEDS INVESTIGATION (truth) -> TRUE POSITIVE (pred): the original
     problem the safety floor was meant to catch. Still happening 10/49
     times even with the floor active — need to know if it's confidently
     wrong or borderline.

  2. TRUE POSITIVE (truth) -> NEEDS INVESTIGATION (pred): the floor's
     side effect. 17 cases now, up from ~0-1 before the floor existed.
     Need to know if these are near the tau boundary (fixable by tuning
     tau) or scattered across a wide similarity range (means the floor's
     LOGIC, not just its threshold, is wrong).

Run:
    python3 diagnose_safety_floor.py --results harness_results.json
"""

import argparse
import json
import statistics


def summarize(label, records):
    print(f"\n=== {label} (n={len(records)}) ===")
    if not records:
        print("  none")
        return

    confidences = [r.get("confidence") for r in records if r.get("confidence") is not None]
    similarities = [r.get("top_similarity") for r in records if r.get("top_similarity") is not None]
    downgraded = [r.get("safety_downgraded") for r in records if r.get("safety_downgraded") is not None]

    if confidences:
        print("  Confidence distribution:")
        for level in ("HIGH", "MEDIUM", "LOW"):
            n = confidences.count(level)
            print(f"    {level:8s}: {n:3d}  ({100*n/len(confidences):.0f}%)")
    else:
        print("  No confidence values recorded (check /classify endpoint passes it through)")

    if similarities:
        print(f"  Similarity: min={min(similarities):.3f} max={max(similarities):.3f} "
              f"mean={statistics.mean(similarities):.3f} median={statistics.median(similarities):.3f}")
        near_tau = sum(1 for s in similarities if 0.25 <= s <= 0.45)
        print(f"  {near_tau}/{len(similarities)} fall within +/-0.10 of the current tau (0.35)")
    else:
        print("  No similarity values recorded (endpoint likely doesn't pass top_similarity through yet)")

    if downgraded:
        n_fired = sum(1 for d in downgraded if d)
        print(f"  Safety floor fired on {n_fired}/{len(downgraded)} of these")

    print("\n  Detail:")
    for r in records:
        sid = r.get("scenario_id", "?")
        conf = r.get("confidence") or "?"
        sim = r.get("top_similarity")
        sim_str = f"{sim:.3f}" if isinstance(sim, (int, float)) else "?"
        dg = r.get("safety_downgraded")
        wl = r.get("wazuh_level")
        hint = r.get("_hint_description", "")
        print(f"    {sid:50s} conf={str(conf):6s} sim={sim_str:6s} "
              f"floor_fired={str(dg):5s} wazuh_lvl={str(wl):4s} | {hint}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="harness_results.json")
    args = ap.parse_args()

    with open(args.results) as f:
        records = json.load(f)

    needs_to_tp = [
        r for r in records
        if r.get("ground_truth_verdict") == "NEEDS INVESTIGATION"
        and r.get("predicted_verdict") == "TRUE POSITIVE"
    ]
    tp_to_needs = [
        r for r in records
        if r.get("ground_truth_verdict") == "TRUE POSITIVE"
        and r.get("predicted_verdict") == "NEEDS INVESTIGATION"
    ]

    summarize("NEEDS INVESTIGATION -> TRUE POSITIVE (still-missed errors)", needs_to_tp)
    summarize("TRUE POSITIVE -> NEEDS INVESTIGATION (floor side-effects)", tp_to_needs)

    print("\n=== Overall interpretation ===")
    tp_confs = [r.get("confidence") for r in tp_to_needs if r.get("confidence")]
    tp_sims = [r.get("top_similarity") for r in tp_to_needs if r.get("top_similarity") is not None]

    if tp_sims:
        near_boundary = sum(1 for s in tp_sims if 0.30 <= s <= 0.40)
        if near_boundary / len(tp_sims) > 0.5:
            print("Most TRUE POSITIVE side-effect downgrades cluster right around tau (0.30-0.40).")
            print("-> This IS a tuning problem: raising tau slightly (e.g. to 0.30 or lower) should")
            print("   recover most of these without losing the NEEDS INVESTIGATION catches.")
        else:
            print("TRUE POSITIVE side-effect downgrades are spread across a wide similarity range,")
            print("not clustered near tau. -> Lowering/raising tau alone won't fix this cleanly —")
            print("there's likely a real coverage-vs-accuracy tradeoff here (Step 3's sweep will show")
            print("the actual curve). Consider gating only on confidence, not similarity, or vice versa,")
            print("rather than requiring both to pass.")
    else:
        print("No top_similarity values found in results — the /classify endpoint likely isn't")
        print("passing top_similarity/safety_downgraded through from classify_alert_with_rag()'s")
        print("return dict yet. Fix that first; this diagnostic can't say anything about tau without it.")


if __name__ == "__main__":
    main()
