#!/usr/bin/env python3
"""
Error overlap analysis: compare FN/FP sets across detectors.

Answers: do ML and our fingerprint detector miss the same queries?
Runs Python detectors only (fast enough for the full corpus).

Usage:
    python3 bench/analyze_errors.py [--corpus bench/data/composite_corpus.csv]
    python3 bench/analyze_errors.py --dump-fn   # also write FN queries to CSVs
"""

import argparse
import csv
import sys
import time
from pathlib import Path

import numpy as np
from tabulate import tabulate

sys.path.insert(0, str(Path(__file__).parent))

from detectors.ours import FingerprintDetector
from detectors.libinjection_det import LibinjectionDetector
from detectors.modsecurity_crs import ModSecurityCRSDetector
from detectors.ml_baseline import MLBaselineDetector

DATA_DIR = Path(__file__).parent / "data"


def load_composite(path: Path) -> tuple[list[str], list[str]]:
    benign, malicious = [], []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sql = row["sql"].strip()
            if not sql:
                continue
            if row["label"] == "malicious":
                malicious.append(sql)
            else:
                benign.append(sql)
    return benign, malicious


def collect_errors(detector, benign, malicious):
    """Return (fn_indices, fp_indices) into malicious/benign lists."""
    fn_idx = []
    for i, sql in enumerate(malicious):
        if not detector.detect(sql):
            fn_idx.append(i)
    fp_idx = []
    for i, sql in enumerate(benign):
        if detector.detect(sql):
            fp_idx.append(i)
    return set(fn_idx), set(fp_idx)


def main():
    parser = argparse.ArgumentParser(description="Error overlap analysis")
    parser.add_argument("--corpus", type=Path, default=DATA_DIR / "composite_corpus.csv")
    parser.add_argument("--ml-train-limit", type=int, default=50_000)
    parser.add_argument("--dump-fn", action="store_true", help="Write FN/FP queries to CSV")
    args = parser.parse_args()

    print("Loading corpus...")
    benign, malicious = load_composite(args.corpus)
    print(f"  Benign: {len(benign):,}  Malicious: {len(malicious):,}")

    # Train our detector
    print("\nTraining fingerprint detector...")
    fp_det = FingerprintDetector()
    fp_det.train(benign)
    print(f"  Allowlist: {len(fp_det.allowlist):,} fingerprints")

    # Train ML detector
    print("Training ML (TF-IDF+LR)...")
    ml_det = MLBaselineDetector()
    rng = np.random.RandomState(42)
    if len(benign) > args.ml_train_limit:
        train_benign = [benign[i] for i in rng.choice(len(benign), args.ml_train_limit, replace=False)]
    else:
        train_benign = benign
    ml_det.train_full(train_benign, malicious)

    # Collect errors for all detectors
    detectors = {
        "Ours (fingerprint)": fp_det,
        "ML (TF-IDF+LR)": ml_det,
        "libinjection": LibinjectionDetector(),
        "OWASP CRS": ModSecurityCRSDetector(),
    }

    errors = {}
    for name, det in detectors.items():
        print(f"\nCollecting errors for {name}...")
        t0 = time.perf_counter()
        fn, fp = collect_errors(det, benign, malicious)
        elapsed = time.perf_counter() - t0
        errors[name] = {"fn": fn, "fp": fp}
        print(f"  FN: {len(fn):,}  FP: {len(fp):,}  ({elapsed:.1f}s)")

    # Pairwise FN overlap matrix
    names = list(errors.keys())
    print(f"\n{'=' * 80}")
    print("FN (False Negative) Overlap Matrix")
    print(f"{'=' * 80}")
    print("Each cell: |A intersect B| / |A union B| (Jaccard), and raw count\n")

    header = ["Detector", "FN count"] + [n.split("(")[0].strip() for n in names]
    rows = []
    for i, a in enumerate(names):
        row = [a, len(errors[a]["fn"])]
        for j, b in enumerate(names):
            fa, fb = errors[a]["fn"], errors[b]["fn"]
            inter = len(fa & fb)
            union = len(fa | fb)
            jaccard = inter / union if union > 0 else 1.0
            row.append(f"{inter}/{union} ({jaccard:.1%})")
        rows.append(row)
    print(tabulate(rows, headers=header, tablefmt="grid"))

    # Detailed FN overlap: Ours vs ML
    ours_fn = errors["Ours (fingerprint)"]["fn"]
    ml_fn = errors["ML (TF-IDF+LR)"]["fn"]
    both_fn = ours_fn & ml_fn
    only_ours = ours_fn - ml_fn
    only_ml = ml_fn - ours_fn

    print(f"\n{'=' * 80}")
    print("Ours vs ML: FN Overlap Detail")
    print(f"{'=' * 80}")
    print(f"  Ours FN:        {len(ours_fn):,}")
    print(f"  ML FN:          {len(ml_fn):,}")
    print(f"  Both miss:      {len(both_fn):,}")
    print(f"  Only Ours miss: {len(only_ours):,}")
    print(f"  Only ML miss:   {len(only_ml):,}")
    if len(ours_fn | ml_fn) > 0:
        print(f"  Jaccard:        {len(both_fn) / len(ours_fn | ml_fn):.3f}")

    # Show the actual queries
    if both_fn:
        print(f"\n--- Queries BOTH miss ({len(both_fn)}) ---")
        for idx in sorted(both_fn)[:20]:
            print(f"  [{idx}] {malicious[idx][:120]}")
    if only_ours:
        print(f"\n--- Only OURS misses ({len(only_ours)}) ---")
        for idx in sorted(only_ours)[:20]:
            print(f"  [{idx}] {malicious[idx][:120]}")
    if only_ml:
        print(f"\n--- Only ML misses ({len(only_ml)}) ---")
        for idx in sorted(only_ml)[:20]:
            print(f"  [{idx}] {malicious[idx][:120]}")

    # FP overlap: Ours vs ML
    ours_fp = errors["Ours (fingerprint)"]["fp"]
    ml_fp = errors["ML (TF-IDF+LR)"]["fp"]
    print(f"\n{'=' * 80}")
    print("Ours vs ML: FP Overlap Detail")
    print(f"{'=' * 80}")
    print(f"  Ours FP:        {len(ours_fp):,}")
    print(f"  ML FP:          {len(ml_fp):,}")
    print(f"  Both flag:      {len(ours_fp & ml_fp):,}")
    print(f"  Only Ours flag: {len(ours_fp - ml_fp):,}")
    print(f"  Only ML flag:   {len(ml_fp - ours_fp):,}")

    # Dump to CSV if requested
    if args.dump_fn:
        out_dir = DATA_DIR / "error_analysis"
        out_dir.mkdir(exist_ok=True)
        for name in names:
            safe = name.replace(" ", "_").replace("(", "").replace(")", "").lower()
            for err_type in ["fn", "fp"]:
                indices = errors[name][err_type]
                source = malicious if err_type == "fn" else benign
                path = out_dir / f"{safe}_{err_type}.csv"
                with open(path, "w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    w.writerow(["index", "sql"])
                    for idx in sorted(indices):
                        w.writerow([idx, source[idx]])
                print(f"Wrote {path} ({len(indices)} rows)")


if __name__ == "__main__":
    main()
