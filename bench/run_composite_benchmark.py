#!/usr/bin/env python3
"""
Composite Corpus Benchmark: all detectors on the 1.2M+ query corpus.

Runs:
  1. Our fingerprint detector (Python, Rust native, Java native)
  2. libinjection (C via Python binding)
  3. OWASP CRS (Python regex)
  4. ML TF-IDF+LR (Python/sklearn)

For ML, training uses a stratified sample (to keep memory/time feasible),
but detection is measured on the FULL corpus.

Usage:
    python3 bench/run_composite_benchmark.py [--corpus bench/data/composite_corpus.csv]
"""

import argparse
import csv
import json
import os
import subprocess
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
RUST_BIN = Path(__file__).parent / "rust_bench" / "target" / "release" / "sqli-bench"
JAVA_DIR = Path(__file__).parent / "java_bench"


def load_composite(path: Path) -> tuple[list[str], list[str]]:
    """Load composite corpus, split into benign/malicious lists."""
    benign = []
    malicious = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sql = row["sql"].strip()
            if not sql:
                continue
            if row["label"] == "malicious":
                malicious.append(sql)
            else:
                benign.append(sql)
    return benign, malicious


def write_split_csvs(benign: list[str], malicious: list[str], out_dir: Path):
    """Write benign.csv and malicious.csv for Rust/Java benchmarks."""
    for name, rows in [("benign_composite.csv", benign), ("malicious_composite.csv", malicious)]:
        path = out_dir / name
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["sql"])
            for sql in rows:
                writer.writerow([sql])


def evaluate(detector, benign: list[str], malicious: list[str], name_override=None):
    """Run detector on both sets, measure TPR/FPR/accuracy/latency."""
    tp = fp = tn = fn = 0
    total_time = 0.0

    for sql in malicious:
        t0 = time.perf_counter()
        flagged = detector.detect(sql)
        total_time += time.perf_counter() - t0
        if flagged:
            tp += 1
        else:
            fn += 1

    for sql in benign:
        t0 = time.perf_counter()
        flagged = detector.detect(sql)
        total_time += time.perf_counter() - t0
        if flagged:
            fp += 1
        else:
            tn += 1

    total = tp + fp + tn + fn
    tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / total if total > 0 else 0.0
    latency_us = (total_time / total * 1e6) if total > 0 else 0.0
    throughput = total / total_time if total_time > 0 else 0.0

    return {
        "detector": name_override or detector.name,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "total": total,
        "tpr": tpr, "fpr": fpr, "accuracy": accuracy,
        "latency_us": latency_us,
        "throughput": throughput,
        "total_time": total_time,
    }


def run_native_benchmark(cmd: list[str], label: str, cwd: Path | None = None) -> dict:
    """Run Rust or Java benchmark as subprocess, parse output."""
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=7200, cwd=cwd)
    output = result.stdout
    if result.returncode != 0:
        print(f"  [!] {label} failed: {result.stderr[:200]}")
        return {}

    metrics = {}
    for line in output.splitlines():
        if "TP:" in line and "FP:" in line:
            parts = line.replace(",", "").split()
            metrics["tp"] = int(parts[1])
            metrics["fp"] = int(parts[3])
            metrics["tn"] = int(parts[5])
            metrics["fn"] = int(parts[7])
        elif "Avg latency:" in line:
            metrics["latency_us"] = float(line.split(":")[1].strip().split()[0])
        elif "Total time:" in line:
            parts = line.split(":")
            metrics["total_time"] = float(parts[1].strip().split()[0])
            metrics["total"] = int(parts[1].strip().split()[2].strip("()"))
        elif "Throughput:" in line:
            metrics["throughput"] = float(line.split(":")[1].strip().split()[0])
    if metrics:
        tp, fn_ = metrics.get("tp", 0), metrics.get("fn", 0)
        fp, tn = metrics.get("fp", 0), metrics.get("tn", 0)
        total = tp + fp + tn + fn_
        metrics["tpr"] = tp / (tp + fn_) if (tp + fn_) > 0 else 0.0
        metrics["fpr"] = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        metrics["accuracy"] = (tp + tn) / total if total > 0 else 0.0
    return metrics


def main():
    parser = argparse.ArgumentParser(description="Composite corpus benchmark")
    parser.add_argument("--corpus", type=Path, default=DATA_DIR / "composite_corpus.csv")
    parser.add_argument("--ml-train-limit", type=int, default=50_000,
                        help="Max benign samples for ML training (default 50K)")
    args = parser.parse_args()

    print("=" * 80)
    print("Composite Corpus Benchmark: All Detectors")
    print("=" * 80)

    print(f"\nLoading {args.corpus}...")
    t0 = time.perf_counter()
    benign, malicious = load_composite(args.corpus)
    load_time = time.perf_counter() - t0
    total_queries = len(benign) + len(malicious)
    print(f"  Benign:    {len(benign):,}")
    print(f"  Malicious: {len(malicious):,}")
    print(f"  Total:     {total_queries:,}")
    print(f"  Load time: {load_time:.1f}s")

    # Write split CSVs for Rust/Java native benchmarks
    print("\nWriting split CSVs for native benchmarks...")
    write_split_csvs(benign, malicious, DATA_DIR)

    results = []

    # --- 1. Our detector (Python) ---
    print("\n[1/6] Ours (Python)...")
    fp_det = FingerprintDetector()
    t0 = time.perf_counter()
    fp_det.train(benign)
    train_time = time.perf_counter() - t0
    print(f"  Allowlist: {len(fp_det.allowlist):,} fingerprints (trained in {train_time:.1f}s)")
    r = evaluate(fp_det, benign, malicious, "Ours (fingerprint)")
    r["impl"] = "Python"
    results.append(r)
    print(f"  TPR={r['tpr']*100:.2f}% FPR={r['fpr']*100:.3f}% "
          f"Latency={r['latency_us']:.0f}μs/q Throughput={r['throughput']:.0f}q/s")

    # --- 2. Our detector (Rust native) ---
    print("\n[2/6] Ours (Rust native)...")
    if not RUST_BIN.exists():
        print("  Building Rust benchmark...")
        subprocess.run(["cargo", "build", "--release"],
                       cwd=RUST_BIN.parent.parent, capture_output=True)
    if RUST_BIN.exists():
        r = run_native_benchmark(
            [str(RUST_BIN),
             "--benign", str(DATA_DIR / "benign_composite.csv"),
             "--malicious", str(DATA_DIR / "malicious_composite.csv")],
            "Rust"
        )
        if not r:
            # Try positional arg (old interface)
            r = run_native_benchmark([str(RUST_BIN), str(DATA_DIR)], "Rust")
        if r:
            r["detector"] = "Ours (fingerprint)"
            r["impl"] = "Rust"
            results.append(r)
            print(f"  TPR={r['tpr']*100:.2f}% FPR={r['fpr']*100:.3f}% "
                  f"Latency={r['latency_us']:.0f}μs/q Throughput={r['throughput']:.0f}q/s")
    else:
        print("  SKIP: Rust binary not available")

    # --- 3. Our detector (Java native) ---
    print("\n[3/6] Ours (Java native)...")
    class_file = JAVA_DIR / "SqliBench.class"
    if not class_file.exists():
        subprocess.run(["javac", "SqliBench.java"], cwd=JAVA_DIR, capture_output=True)
    if class_file.exists() or (JAVA_DIR / "SqliBench.java").exists():
        r = run_native_benchmark(
            ["java", "-Xss4m", "-Xmx16g", "SqliBench",
             "--benign", str(DATA_DIR / "benign_composite.csv"),
             "--malicious", str(DATA_DIR / "malicious_composite.csv")],
            "Java",
            cwd=JAVA_DIR,
        )
        if r:
            r["detector"] = "Ours (fingerprint)"
            r["impl"] = "Java"
            results.append(r)
            print(f"  TPR={r['tpr']*100:.2f}% FPR={r['fpr']*100:.3f}% "
                  f"Latency={r['latency_us']:.0f}μs/q Throughput={r['throughput']:.0f}q/s")
    else:
        print("  SKIP: Java not available")

    # --- 4. libinjection (C) ---
    print("\n[4/6] libinjection (C)...")
    r = evaluate(LibinjectionDetector(), benign, malicious)
    r["impl"] = "C"
    results.append(r)
    print(f"  TPR={r['tpr']*100:.2f}% FPR={r['fpr']*100:.3f}% "
          f"Latency={r['latency_us']:.1f}μs/q Throughput={r['throughput']:.0f}q/s")

    # --- 5. OWASP CRS (Python) ---
    print("\n[5/6] OWASP CRS (Python regex)...")
    r = evaluate(ModSecurityCRSDetector(), benign, malicious)
    r["impl"] = "Python"
    results.append(r)
    print(f"  TPR={r['tpr']*100:.2f}% FPR={r['fpr']*100:.3f}% "
          f"Latency={r['latency_us']:.1f}μs/q Throughput={r['throughput']:.0f}q/s")

    # --- 6. ML TF-IDF+LR ---
    print(f"\n[6/6] ML TF-IDF+LR (Python, train limit={args.ml_train_limit:,})...")
    ml_det = MLBaselineDetector()
    # Stratified sample for training (full corpus is too large for TF-IDF)
    rng = np.random.RandomState(42)
    if len(benign) > args.ml_train_limit:
        train_benign = [benign[i] for i in rng.choice(len(benign), args.ml_train_limit, replace=False)]
    else:
        train_benign = benign
    print(f"  Training on {len(train_benign):,} benign + {len(malicious):,} malicious...")
    t0 = time.perf_counter()
    ml_det.train_full(train_benign, malicious)
    train_time = time.perf_counter() - t0
    print(f"  Training took {train_time:.1f}s")
    r = evaluate(ml_det, benign, malicious)
    r["impl"] = "Python"
    results.append(r)
    print(f"  TPR={r['tpr']*100:.2f}% FPR={r['fpr']*100:.3f}% "
          f"Latency={r['latency_us']:.1f}μs/q Throughput={r['throughput']:.0f}q/s")

    # --- Summary table ---
    print(f"\n{'=' * 90}")
    print("RESULTS: Composite Corpus Benchmark")
    print(f"{'=' * 90}")
    headers = ["Detector", "Impl", "TPR(%)", "FPR(%)", "Acc(%)",
               "μs/q", "q/s", "Time(s)"]
    table = []
    for r in results:
        table.append([
            r["detector"], r["impl"],
            f"{r['tpr']*100:.2f}", f"{r['fpr']*100:.3f}", f"{r['accuracy']*100:.2f}",
            f"{r['latency_us']:.1f}", f"{r['throughput']:.0f}",
            f"{r['total_time']:.1f}",
        ])
    print(tabulate(table, headers=headers, tablefmt="grid"))

    # Confusion matrix
    print(f"\n{'=' * 90}")
    print("Confusion Matrix")
    print(f"{'=' * 90}")
    cm_headers = ["Detector", "Impl", "TP", "FP", "TN", "FN"]
    cm_table = [[r["detector"], r["impl"], r["tp"], r["fp"], r["tn"], r["fn"]]
                for r in results]
    print(tabulate(cm_table, headers=cm_headers, tablefmt="grid"))

    # JSON output
    json_out = []
    for r in results:
        json_out.append({
            "detector": r["detector"], "impl": r["impl"],
            "tpr": f"{r['tpr']*100:.2f}", "fpr": f"{r['fpr']*100:.3f}",
            "accuracy": f"{r['accuracy']*100:.2f}",
            "latency_us": round(r["latency_us"], 1),
            "throughput_qps": round(r["throughput"]),
            "total_s": round(r["total_time"], 1),
            "tp": r["tp"], "fp": r["fp"], "tn": r["tn"], "fn": r["fn"],
        })
    out_path = DATA_DIR / "composite_results.json"
    with open(out_path, "w") as f:
        json.dump(json_out, f, indent=2)
    print(f"\nResults saved to {out_path}")

    print(f"""
Notes:
  - Corpus: {len(benign):,} benign + {len(malicious):,} malicious = {total_queries:,} queries
  - ML trained on {len(train_benign):,} benign (sampled) + {len(malicious):,} malicious;
    detection measured on the full corpus.
  - Rust/Java benchmarks read benign_composite.csv and malicious_composite.csv.
  - Single-threaded; measures pure detection throughput.
""")


if __name__ == "__main__":
    main()
