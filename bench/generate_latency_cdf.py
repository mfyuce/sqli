#!/usr/bin/env python3
"""
Generate latency CDF data and plot for fig:latency-cdf.

Measures per-query detection latency of the Python fingerprint detector
on a sample from the composite corpus and produces:
  - bench/data/latency_cdf_data.csv  (raw latency samples)
  - bench/data/latency_cdf.png       (CDF plot)

Usage:
    python3 bench/generate_latency_cdf.py [--corpus bench/data/composite_corpus.csv]
                                          [--samples 5000]
"""

import argparse
import csv
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).parent))

from detectors.ours import FingerprintDetector

DATA_DIR = Path(__file__).parent / "data"


def main():
    parser = argparse.ArgumentParser(description="Latency CDF generator")
    parser.add_argument("--corpus", type=Path, default=DATA_DIR / "composite_corpus.csv")
    parser.add_argument("--samples", type=int, default=5000,
                        help="Number of queries to time (default 5000)")
    args = parser.parse_args()

    print("Loading corpus...")
    all_queries = []
    benign = []
    with open(args.corpus, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sql = row["sql"].strip()
            if not sql:
                continue
            all_queries.append(sql)
            if row["label"] != "malicious":
                benign.append(sql)

    print(f"  Total: {len(all_queries):,}  Benign (for training): {len(benign):,}")

    print("Training fingerprint detector...")
    det = FingerprintDetector()
    det.train(benign)
    print(f"  Allowlist: {len(det.allowlist):,} fingerprints")

    # Sample queries for latency measurement
    rng = np.random.RandomState(42)
    n = min(args.samples, len(all_queries))
    indices = rng.choice(len(all_queries), n, replace=False)
    sample = [all_queries[i] for i in indices]

    # Warm up
    print(f"Measuring latency on {n} queries...")
    for q in sample[:100]:
        det.detect(q)

    # Measure
    latencies_ms = []
    for q in sample:
        t0 = time.perf_counter()
        det.detect(q)
        elapsed = (time.perf_counter() - t0) * 1000  # ms
        latencies_ms.append(elapsed)

    latencies = np.array(latencies_ms)
    print(f"  Median: {np.median(latencies):.3f} ms")
    print(f"  Mean:   {np.mean(latencies):.3f} ms")
    print(f"  P95:    {np.percentile(latencies, 95):.3f} ms")
    print(f"  P99:    {np.percentile(latencies, 99):.3f} ms")
    print(f"  Max:    {np.max(latencies):.3f} ms")

    # Save raw data
    csv_path = DATA_DIR / "latency_cdf_data.csv"
    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["latency_ms"])
        for v in latencies_ms:
            w.writerow([f"{v:.6f}"])
    print(f"Saved raw data to {csv_path}")

    # Generate plot
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        sorted_lat = np.sort(latencies)
        cdf = np.arange(1, len(sorted_lat) + 1) / len(sorted_lat)

        fig, ax = plt.subplots(figsize=(6, 4))
        ax.plot(sorted_lat, cdf, linewidth=1.5)
        ax.set_xlabel("Latency (ms)")
        ax.set_ylabel("CDF")
        ax.set_title(f"Fingerprint Detector Latency CDF (n={n})")
        ax.set_xlim(left=0)
        ax.set_ylim(0, 1.02)
        ax.axhline(y=0.5, color="gray", linestyle="--", linewidth=0.5, label="Median")
        ax.axhline(y=0.95, color="gray", linestyle=":", linewidth=0.5, label="P95")
        ax.legend()
        ax.grid(True, alpha=0.3)
        fig.tight_layout()

        png_path = DATA_DIR / "latency_cdf.png"
        fig.savefig(png_path, dpi=150)
        print(f"Saved plot to {png_path}")
        plt.close()
    except ImportError:
        print("matplotlib not available; skipping plot generation")
        print("Install with: pip install matplotlib")


if __name__ == "__main__":
    main()
