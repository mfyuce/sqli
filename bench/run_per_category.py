#!/usr/bin/env python3
"""
Per-source detection rate for Table tab:per_category.

Reports detection rate of the fingerprint detector broken down by corpus
source (IEEE DataPort, Kaggle, Handcrafted, DVWA-style, etc.).

Usage:
    python3 bench/run_per_category.py [--corpus bench/data/composite_corpus.csv]
"""

import argparse
import csv
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from tabulate import tabulate

sys.path.insert(0, str(Path(__file__).parent))

from detectors.ours import FingerprintDetector

DATA_DIR = Path(__file__).parent / "data"


def main():
    parser = argparse.ArgumentParser(description="Per-source detection rate")
    parser.add_argument("--corpus", type=Path, default=DATA_DIR / "composite_corpus.csv")
    args = parser.parse_args()

    print("Loading corpus...")
    benign = []
    malicious_by_source = defaultdict(list)
    with open(args.corpus, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sql = row["sql"].strip()
            if not sql:
                continue
            if row["label"] == "malicious":
                source = row.get("source", "unknown")
                malicious_by_source[source].append(sql)
            else:
                benign.append(sql)

    total_mal = sum(len(v) for v in malicious_by_source.values())
    print(f"  Benign: {len(benign):,}  Malicious: {total_mal:,} ({len(malicious_by_source)} sources)")

    print("\nTraining fingerprint detector...")
    det = FingerprintDetector()
    det.train(benign)
    print(f"  Allowlist: {len(det.allowlist):,} fingerprints")

    print("\nDetecting by source...")
    results = []
    total_detected = 0
    total_count = 0
    for source in sorted(malicious_by_source.keys()):
        queries = malicious_by_source[source]
        detected = sum(1 for q in queries if det.detect(q))
        rate = detected / len(queries) * 100 if queries else 0
        fn = len(queries) - detected
        results.append([source, len(queries), detected, fn, f"{rate:.2f}"])
        total_detected += detected
        total_count += len(queries)

    total_rate = total_detected / total_count * 100 if total_count else 0
    results.append(["TOTAL", total_count, total_detected,
                    total_count - total_detected, f"{total_rate:.2f}"])

    print()
    headers = ["Source", "Malicious", "Detected", "FN", "Rate (%)"]
    print(tabulate(results, headers=headers, tablefmt="grid"))

    # Also report FP
    print("\nFalse positives on benign set...")
    fp = sum(1 for q in benign if det.detect(q))
    print(f"  FP: {fp} / {len(benign):,} ({fp/len(benign)*100:.4f}%)")


if __name__ == "__main__":
    main()
