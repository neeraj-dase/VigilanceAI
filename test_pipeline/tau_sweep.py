import json, sys

path = sys.argv[1] if len(sys.argv) > 1 else "dev_results.json"
rows = json.load(open(path))
rows = rows if isinstance(rows, list) else rows.get("results", rows.get("scenarios", []))
rows = [r for r in rows if r.get("top_similarity") is not None]

print(f"{'tau':>5} {'accepted':>9} {'coverage':>9} {'accuracy':>9} {'need_inv_share':>14}")
for i in range(30, 81, 5):
    tau = i / 100
    accepted = [r for r in rows if r["top_similarity"] >= tau]
    if not accepted:
        print(f"{tau:5.2f} {0:9d} {'0.0%':>9} {'n/a':>9} {'n/a':>14}")
        continue
    correct = sum(1 for r in accepted if r["predicted_verdict"] == r["ground_truth_verdict"])
    below = [r for r in rows if r["top_similarity"] < tau]
    need_inv = sum(1 for r in below if r["ground_truth_verdict"] == "NEEDS INVESTIGATION")
    print(f"{tau:5.2f} {len(accepted):9d} {len(accepted)/len(rows):9.1%} "
          f"{correct/len(accepted):9.1%} {need_inv/max(1,len(below)):14.1%}")

# Calibration check: accuracy should rise HIGH > MEDIUM > LOW
print("\nCalibration by confidence bucket:")
for c in ("HIGH", "MEDIUM", "LOW"):
    bucket = [r for r in rows if r["confidence"] == c]
    if bucket:
        acc = sum(1 for r in bucket if r["predicted_verdict"] == r["ground_truth_verdict"]) / len(bucket)
        print(f"  {c:6s} n={len(bucket):4d} accuracy={acc:.1%}")
