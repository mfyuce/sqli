#!/usr/bin/env python3
"""
R2-1: source-disjoint (tenant-style) split benchmark.

Seeds the allowlist from grafana benign only (the largest single
tenant).  Tests on every non-grafana row plus the malicious corpus.
Reports TP/FP/TN/FN under both row-weighted and unique-template
accounting, with Wilson 95% binomial CIs.

Output:
- bench/data/r2_split_results.json (machine-readable)
- prints a tabulate-style report to stdout
"""

import csv
import hashlib
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from detectors.ours import FingerprintDetector, classify

# Increase CSV field size to accommodate long SQL queries
csv.field_size_limit(sys.maxsize)

CORPUS_XZ = Path(__file__).parent / "data" / "composite_corpus.csv.xz"
OUT_JSON  = Path(__file__).parent / "data" / "r2_split_results.json"

SEED_BENIGN_SOURCES = {"grafana"}  # tenants used to seed allowlist


def wilson(x: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson 95% binomial CI (low, high) for proportion x/n."""
    if n == 0:
        return (0.0, 0.0)
    p = x / n
    denom = 1 + z*z/n
    centre = (p + z*z/(2*n)) / denom
    margin = (z * math.sqrt(p*(1-p)/n + z*z/(4*n*n))) / denom
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def main():
    import lzma

    det = FingerprintDetector()

    # First pass: seed the allowlist from grafana benign only
    print(f"Pass 1: seeding allowlist from {SEED_BENIGN_SOURCES}...", file=sys.stderr)
    seed_count = 0
    with lzma.open(CORPUS_XZ, "rt", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row["label"] == "benign" and row["source"] in SEED_BENIGN_SOURCES:
                sql = row["sql"].strip()
                if sql:
                    h = classify(sql)
                    if h is not None:
                        det.allowlist.add(h)
                    seed_count += 1
                    if seed_count % 200000 == 0:
                        print(f"  seeded {seed_count} rows, allowlist size {len(det.allowlist)}",
                              file=sys.stderr)

    print(f"  total seed rows: {seed_count}, unique fingerprints: {len(det.allowlist)}",
          file=sys.stderr)

    # Second pass: evaluate on every row that wasn't used to seed
    print("Pass 2: evaluating held-out rows...", file=sys.stderr)
    n_eval = 0
    tp = fp = tn = fn = 0
    benign_templates_seen = set()
    malicious_templates_seen = set()
    tp_t = fp_t = tn_t = fn_t = 0  # per-template counts

    # Held-out benign sources (everything not in seed)
    held_benign_by_src: dict[str, dict] = defaultdict(lambda: {"n": 0, "fp": 0})

    with lzma.open(CORPUS_XZ, "rt", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sql = row["sql"].strip()
            if not sql:
                continue
            label = row["label"]
            source = row["source"]

            # Skip the seed split (we never evaluate it)
            if label == "benign" and source in SEED_BENIGN_SOURCES:
                continue

            h = classify(sql)
            # If h is None (too-short canonical), the detector blocks by default
            allowed = (h is not None) and (h in det.allowlist)
            key = h if h is not None else f"__short__:{sql[:32]}"

            if label == "malicious":
                if allowed:
                    fn += 1
                else:
                    tp += 1
                if key not in malicious_templates_seen:
                    malicious_templates_seen.add(key)
                    if allowed:
                        fn_t += 1
                    else:
                        tp_t += 1
            else:  # benign
                if allowed:
                    tn += 1
                else:
                    fp += 1
                    held_benign_by_src[source]["fp"] += 1
                held_benign_by_src[source]["n"] += 1
                if key not in benign_templates_seen:
                    benign_templates_seen.add(key)
                    if allowed:
                        tn_t += 1
                    else:
                        fp_t += 1

            n_eval += 1
            if n_eval % 200000 == 0:
                print(f"  evaluated {n_eval} rows", file=sys.stderr)

    # Headline metrics
    benign_eval = tn + fp
    malicious_eval = tp + fn
    benign_block_fpr = fp / benign_eval if benign_eval else 0.0
    malicious_allow_fnr = fn / malicious_eval if malicious_eval else 0.0
    tpr = tp / malicious_eval if malicious_eval else 0.0
    fpr_lo, fpr_hi = wilson(fp, benign_eval)
    fnr_lo, fnr_hi = wilson(fn, malicious_eval)
    tpr_lo, tpr_hi = wilson(tp, malicious_eval)

    # Per-template
    benign_t = tn_t + fp_t
    malicious_t = tp_t + fn_t
    fpr_t = fp_t / benign_t if benign_t else 0.0
    fnr_t = fn_t / malicious_t if malicious_t else 0.0
    fpr_t_lo, fpr_t_hi = wilson(fp_t, benign_t)
    fnr_t_lo, fnr_t_hi = wilson(fn_t, malicious_t)

    result = {
        "seed_sources": sorted(SEED_BENIGN_SOURCES),
        "seed_rows": seed_count,
        "allowlist_size": len(det.allowlist),
        "row_weighted": {
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "benign_eval": benign_eval, "malicious_eval": malicious_eval,
            "tpr": tpr, "tpr_ci95": [tpr_lo, tpr_hi],
            "benign_block_fpr": benign_block_fpr, "fpr_ci95": [fpr_lo, fpr_hi],
            "malicious_allow_fnr": malicious_allow_fnr, "fnr_ci95": [fnr_lo, fnr_hi],
        },
        "per_template": {
            "tp": tp_t, "fp": fp_t, "tn": tn_t, "fn": fn_t,
            "benign_eval": benign_t, "malicious_eval": malicious_t,
            "benign_block_fpr": fpr_t, "fpr_ci95": [fpr_t_lo, fpr_t_hi],
            "malicious_allow_fnr": fnr_t, "fnr_ci95": [fnr_t_lo, fnr_t_hi],
        },
        "held_benign_by_source": {
            src: {**d, "fpr": d["fp"] / d["n"] if d["n"] else 0.0,
                  "fpr_ci95": list(wilson(d["fp"], d["n"]))}
            for src, d in held_benign_by_src.items()
        },
    }
    OUT_JSON.write_text(json.dumps(result, indent=2))

    print("\n=== R2-1 source-disjoint split results ===")
    print(f"Seed sources: {sorted(SEED_BENIGN_SOURCES)}")
    print(f"Seed rows: {seed_count}, unique fingerprints: {len(det.allowlist)}")
    print()
    print("Row-weighted (held-out benign + all malicious):")
    print(f"  TPR              : {tpr*100:.4f}%  [95% CI {tpr_lo*100:.4f} - {tpr_hi*100:.4f}]")
    print(f"  benign-block FPR : {benign_block_fpr*100:.4f}%  [95% CI {fpr_lo*100:.4f} - {fpr_hi*100:.4f}]  ({fp}/{benign_eval})")
    print(f"  mal-allow   FNR  : {malicious_allow_fnr*100:.4f}%  [95% CI {fnr_lo*100:.4f} - {fnr_hi*100:.4f}]  ({fn}/{malicious_eval})")
    print()
    print("Per-template (dedup by canonical fingerprint):")
    print(f"  benign-block FPR : {fpr_t*100:.4f}%  [95% CI {fpr_t_lo*100:.4f} - {fpr_t_hi*100:.4f}]  ({fp_t}/{benign_t})")
    print(f"  mal-allow   FNR  : {fnr_t*100:.4f}%  [95% CI {fnr_t_lo*100:.4f} - {fnr_t_hi*100:.4f}]  ({fn_t}/{malicious_t})")
    print()
    print("Held-out benign FPR by source:")
    for src, d in sorted(held_benign_by_src.items(), key=lambda kv: -kv[1]["n"]):
        fpr_s_lo, fpr_s_hi = wilson(d["fp"], d["n"])
        print(f"  {src:25s} n={d['n']:>7d} fp={d['fp']:>5d}  fpr={d['fp']/d['n']*100:.4f}% [95% CI {fpr_s_lo*100:.4f}-{fpr_s_hi*100:.4f}]")

    print(f"\nResults written to {OUT_JSON}")


if __name__ == "__main__":
    main()
