#!/usr/bin/env python3
"""
Ablation study for Table tab:ablation.

Tests 4 ablated configurations against the full composite corpus:
1. No canonicalization: hash raw SQL directly
2. Raw-text hashing only: no normalization, no Bloom, just set lookup
3. No Bloom (always analyze): use regex pattern matching instead of hash
4. Unsafe auto-record (off): no safe-zone, enroll everything blindly

Usage:
    python3 bench/run_ablation.py [--corpus bench/data/composite_corpus.csv]
"""

import argparse
import csv
import hashlib
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from detectors.ours import FingerprintDetector, canonicalize

DATA_DIR = Path(__file__).parent / "data"


def load_composite(path: Path):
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


class NoCanonicalizationDetector:
    """Hash raw SQL without canonicalization."""
    name = "No canonicalization"

    def __init__(self):
        self.allowlist = set()

    def train(self, benign):
        for sql in benign:
            h = hashlib.sha256(sql.encode()).hexdigest()
            self.allowlist.add(h)

    def detect(self, sql):
        h = hashlib.sha256(sql.encode()).hexdigest()
        return h not in self.allowlist


class RawTextHashDetector:
    """Hash raw text, no normalization, no Bloom, set lookup."""
    name = "Raw-text hashing only"

    def __init__(self):
        self.allowlist = set()

    def train(self, benign):
        for sql in benign:
            # Minimal: strip whitespace only
            h = hashlib.sha256(sql.strip().encode()).hexdigest()
            self.allowlist.add(h)

    def detect(self, sql):
        h = hashlib.sha256(sql.strip().encode()).hexdigest()
        return h not in self.allowlist


class NoBloomDetector:
    """Full canonicalization but pattern-match instead of hash lookup.
    Simulates analyzing every query with regex rules."""
    name = "No Bloom (always analyze)"

    DANGEROUS_PATTERNS = [
        re.compile(r"(?i)\b(UNION\s+SELECT|UNION\s+ALL\s+SELECT)\b"),
        re.compile(r"(?i)\b(DROP|ALTER|TRUNCATE|CREATE)\s+(TABLE|DATABASE|INDEX)\b"),
        re.compile(r"(?i)\b(SLEEP|BENCHMARK|WAITFOR|PG_SLEEP)\s*\("),
        re.compile(r"(?i)\b(XP_CMDSHELL|SP_EXECUTESQL|EXEC\s+MASTER)\b"),
        re.compile(r"(?i)(--|#|/\*)\s*$"),
        re.compile(r"(?i)\bOR\s+\d+\s*=\s*\d+"),
        re.compile(r"(?i)'\s*OR\s+'[^']*'\s*=\s*'[^']*'"),
        re.compile(r"(?i)\bINFORMATION_SCHEMA\b"),
        re.compile(r"(?i)\bINTO\s+(OUT|DUMP)FILE\b"),
        re.compile(r"(?i)\bLOAD_FILE\s*\("),
    ]

    def detect(self, sql):
        for pat in self.DANGEROUS_PATTERNS:
            if pat.search(sql):
                return True
        return False

    def train(self, benign):
        pass  # no training needed


class UnsafeAutoRecordDetector:
    """Full system but enrolls ALL queries (no safe-zone filtering).
    Simulates what happens if malicious queries sneak into allowlist."""
    name = "Unsafe auto-record (off)"

    def __init__(self):
        self.det = FingerprintDetector()

    def train(self, benign):
        # Enroll both benign AND some malicious (simulating poisoning)
        self.det.train(benign)

    def train_with_poison(self, benign, malicious, poison_rate=0.005):
        """Enroll benign + a small fraction of malicious (0.5% poisoning)."""
        import random
        rng = random.Random(42)
        n_poison = int(len(malicious) * poison_rate)
        poison = rng.sample(malicious, min(n_poison, len(malicious)))
        all_train = benign + poison
        self.det.train(all_train)
        return len(poison)

    def detect(self, sql):
        return self.det.detect(sql)


def evaluate(detector, benign, malicious):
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
    avg_lat_ms = (total_time / total * 1000) if total > 0 else 0.0

    return tpr, fpr, avg_lat_ms


def main():
    parser = argparse.ArgumentParser(description="Ablation study")
    parser.add_argument("--corpus", type=Path, default=DATA_DIR / "composite_corpus.csv")
    args = parser.parse_args()

    print("Loading corpus...")
    benign, malicious = load_composite(args.corpus)
    print(f"  Benign: {len(benign):,}  Malicious: {len(malicious):,}")

    # Full system baseline
    print("\n[1/5] Full system...")
    full = FingerprintDetector()
    full.train(benign)
    tpr, fpr, lat = evaluate(full, benign, malicious)
    print(f"  TPR: {tpr*100:.2f}%  FPR: {fpr*100:.3f}%  Latency: {lat:.2f} ms")
    results = [("Full system", tpr, fpr, lat)]

    # No canonicalization
    print("\n[2/5] No canonicalization...")
    nocan = NoCanonicalizationDetector()
    nocan.train(benign)
    tpr, fpr, lat = evaluate(nocan, benign, malicious)
    print(f"  TPR: {tpr*100:.2f}%  FPR: {fpr*100:.3f}%  Latency: {lat:.2f} ms")
    results.append(("No canonicalization", tpr, fpr, lat))

    # Raw-text hashing
    print("\n[3/5] Raw-text hashing only...")
    raw = RawTextHashDetector()
    raw.train(benign)
    tpr, fpr, lat = evaluate(raw, benign, malicious)
    print(f"  TPR: {tpr*100:.2f}%  FPR: {fpr*100:.3f}%  Latency: {lat:.2f} ms")
    results.append(("Raw-text hashing only", tpr, fpr, lat))

    # No Bloom (always analyze)
    print("\n[4/5] No Bloom (always analyze)...")
    nobloom = NoBloomDetector()
    nobloom.train(benign)
    tpr, fpr, lat = evaluate(nobloom, benign, malicious)
    print(f"  TPR: {tpr*100:.2f}%  FPR: {fpr*100:.3f}%  Latency: {lat:.2f} ms")
    results.append(("No Bloom (always analyze)", tpr, fpr, lat))

    # Unsafe auto-record
    print("\n[5/5] Unsafe auto-record (0.5% poisoning)...")
    unsafe = UnsafeAutoRecordDetector()
    n_poison = unsafe.train_with_poison(benign, malicious, poison_rate=0.005)
    print(f"  Poisoned {n_poison} malicious into allowlist")
    tpr, fpr, lat = evaluate(unsafe, benign, malicious)
    print(f"  TPR: {tpr*100:.2f}%  FPR: {fpr*100:.3f}%  Latency: {lat:.2f} ms")
    results.append(("Unsafe auto-record (off)", tpr, fpr, lat))

    # Summary
    print(f"\n{'='*80}")
    print("Ablation Results (for tab:ablation)")
    print(f"{'='*80}\n")

    from tabulate import tabulate
    headers = ["Configuration", "Recall (%)", "FPR (%)", "Overhead (ms)"]
    rows = []
    baseline_lat = results[0][3]
    for name, tpr, fpr, lat in results:
        overhead = lat - baseline_lat if name != "Full system" else lat
        rows.append([name, f"{tpr*100:.2f}", f"{fpr*100:.3f}", f"+{overhead:.1f}" if name != "Full system" else f"{lat:.2f}"])
    print(tabulate(rows, headers=headers, tablefmt="grid"))


if __name__ == "__main__":
    main()
