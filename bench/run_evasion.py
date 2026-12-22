#!/usr/bin/env python3
"""
Semantic Evasion Resilience Experiment.

Tests how each detector handles structurally valid queries
that carry malicious intent (reviewer #14 concern).

Usage:
    python run_evasion.py
"""

import csv
import sys
from pathlib import Path
from tabulate import tabulate

sys.path.insert(0, str(Path(__file__).parent))

from detectors.ours import FingerprintDetector
from detectors.libinjection_det import LibinjectionDetector
from detectors.modsecurity_crs import ModSecurityCRSDetector
from detectors.ml_baseline import MLBaselineDetector

DATA_DIR = Path(__file__).parent / "data"


def load_benign() -> list[str]:
    rows = []
    with open(DATA_DIR / "benign.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["sql"].strip():
                rows.append(row["sql"].strip())
    return rows


def load_malicious() -> list[str]:
    rows = []
    with open(DATA_DIR / "malicious.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["sql"].strip():
                rows.append(row["sql"].strip())
    return rows


def load_evasion() -> list[dict]:
    rows = []
    with open(DATA_DIR / "semantic_evasion.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            rows.append(row)
    return rows


def main():
    print("=" * 80)
    print("Semantic Evasion Resilience Experiment")
    print("=" * 80)

    benign = load_benign()
    malicious = load_malicious()
    evasion = load_evasion()
    print(f"\nEvasion samples: {len(evasion)}")
    print(f"Benign corpus (for training): {len(benign)}")
    print(f"Malicious corpus (for ML training): {len(malicious)}")

    # Init detectors
    fp_det = FingerprintDetector()
    fp_det.train(benign)

    li_det = LibinjectionDetector()

    crs_det = ModSecurityCRSDetector()

    ml_det = MLBaselineDetector()
    ml_det.train_full(benign, malicious)

    detectors = [fp_det, li_det, crs_det, ml_det]

    # Per-sample results
    print(f"\n{'='*80}")
    print("Per-Sample Detection Results")
    print(f"{'='*80}\n")

    headers = ["#", "Category", "SQL (truncated)"] + [d.name for d in detectors]
    rows = []

    for i, ev in enumerate(evasion):
        sql = ev["sql"]
        cat = ev["category"]
        sql_short = sql[:60] + "..." if len(sql) > 60 else sql
        row = [i + 1, cat, sql_short]
        for det in detectors:
            flagged = det.detect(sql)
            row.append("BLOCKED" if flagged else "missed")
        rows.append(row)

    print(tabulate(rows, headers=headers, tablefmt="grid", maxcolwidths=[4, 18, 62, 10, 12, 15, 12]))

    # Summary
    print(f"\n{'='*80}")
    print("Summary: Detection Rate on Semantic Evasion Set")
    print(f"{'='*80}\n")

    summary_headers = ["Detector", "Detected", "Missed", "Detection Rate (%)"]
    summary_rows = []
    for det in detectors:
        detected = sum(1 for ev in evasion if det.detect(ev["sql"]))
        missed = len(evasion) - detected
        rate = detected / len(evasion) * 100 if evasion else 0
        summary_rows.append([det.name, detected, missed, f"{rate:.1f}"])

    print(tabulate(summary_rows, headers=summary_headers, tablefmt="grid"))

    # Analysis
    print(f"""
Analysis:
  Semantic evasion payloads are structurally valid SQL that carry malicious
  intent (data exfiltration, privilege escalation, evidence tampering).

  - Our fingerprint approach blocks ANY query not in the allowlist, so it
    catches novel attack structures by default, but it requires the allowlist
    to be comprehensive for legitimate queries.

  - libinjection only flags known SQLi fingerprints, so it misses attacks
    that use valid SQL syntax.

  - OWASP CRS has broad keyword/pattern coverage but generates false positives
    on legitimate queries containing similar patterns.

  - The ML baseline depends on training distribution; novel attack structures
    not seen in training may be missed.

  This experiment directly addresses Reviewer #14's concern about
  "adversarial intent that preserves acceptable structure."
""")


if __name__ == "__main__":
    main()
