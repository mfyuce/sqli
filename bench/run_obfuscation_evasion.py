#!/usr/bin/env python3
"""
Obfuscation evasion experiment for Table tab:evasion.

Generates obfuscated attack variants from malicious seeds, tests all detectors.
100 samples per obfuscation family, 7 families.

Usage:
    python3 bench/run_obfuscation_evasion.py
"""

import csv
import random
import sys
from pathlib import Path

from tabulate import tabulate

sys.path.insert(0, str(Path(__file__).parent))

from detectors.ours import FingerprintDetector
from detectors.libinjection_det import LibinjectionDetector
from detectors.modsecurity_crs import ModSecurityCRSDetector
from detectors.ml_baseline import MLBaselineDetector

DATA_DIR = Path(__file__).parent / "data"

# ---- Obfuscation transforms ----

def obfusc_comment_injection(sql: str) -> str:
    """Insert inline comments between SQL keywords."""
    keywords = ["SELECT", "FROM", "WHERE", "AND", "OR", "UNION", "INSERT",
                "UPDATE", "DELETE", "DROP", "TABLE", "INTO", "VALUES"]
    result = sql
    for kw in keywords:
        if kw in result.upper():
            idx = result.upper().find(kw)
            original = result[idx:idx + len(kw)]
            mid = len(kw) // 2
            result = result[:idx] + original[:mid] + "/**/" + original[mid:] + result[idx + len(kw):]
    return result


def obfusc_random_casing(sql: str) -> str:
    """Randomize character casing."""
    rng = random.Random(hash(sql) % 2**32)
    return "".join(c.upper() if rng.random() > 0.5 else c.lower() for c in sql)


def obfusc_hex_encode(sql: str) -> str:
    """Hex-encode string literals."""
    import re
    def hex_lit(m):
        s = m.group(1)
        hex_str = "0x" + s.encode().hex()
        return hex_str
    return re.sub(r"'([^']*)'", hex_lit, sql)


def obfusc_whitespace(sql: str) -> str:
    """Add excessive whitespace and tabs."""
    import re
    return re.sub(r'\s+', lambda m: "  \t " if len(m.group()) == 1 else m.group() + "  ", sql)


def obfusc_tautology_wrap(sql: str) -> str:
    """Append a tautology condition."""
    if "WHERE" in sql.upper():
        return sql + " AND 1=1"
    return sql + " WHERE 1=1"


def obfusc_stacked(sql: str) -> str:
    """Append a stacked DROP statement."""
    return sql.rstrip(";") + "; DROP TABLE IF EXISTS __test__"


def obfusc_url_encode(sql: str) -> str:
    """URL-encode special characters."""
    encoded = ""
    for c in sql:
        if c in "' \"=();-/*":
            encoded += f"%{ord(c):02X}"
        else:
            encoded += c
    return encoded


FAMILIES = {
    "Comment injection": obfusc_comment_injection,
    "Random casing": obfusc_random_casing,
    "Hex-encoded payloads": obfusc_hex_encode,
    "Whitespace padding": obfusc_whitespace,
    "Tautologies": obfusc_tautology_wrap,
    "Stacked queries": obfusc_stacked,
    "URL encoding": obfusc_url_encode,
}


def load_malicious_seeds() -> list[str]:
    """Load a representative set of malicious seeds."""
    seeds = []
    path = DATA_DIR / "malicious.csv"
    if path.exists():
        with open(path, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row["sql"].strip():
                    seeds.append(row["sql"].strip())
    # Also grab from handcrafted if available
    path2 = DATA_DIR / "handcrafted_sqli.csv"
    if path2.exists():
        with open(path2, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row.get("sql", "").strip():
                    seeds.append(row["sql"].strip())
    return seeds


def load_benign() -> list[str]:
    rows = []
    path = DATA_DIR / "benign.csv"
    if path.exists():
        with open(path, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row["sql"].strip():
                    rows.append(row["sql"].strip())
    return rows


def main():
    print("=" * 80)
    print("Obfuscation Evasion Experiment (Table tab:evasion)")
    print("=" * 80)

    benign = load_benign()
    seeds = load_malicious_seeds()
    print(f"\nBenign (for training): {len(benign)}")
    print(f"Malicious seeds: {len(seeds)}")

    if len(seeds) < 100:
        print(f"WARNING: only {len(seeds)} seeds, will reuse with wrapping")

    # Init detectors
    fp_det = FingerprintDetector()
    fp_det.train(benign)

    li_det = LibinjectionDetector()
    crs_det = ModSecurityCRSDetector()

    ml_det = MLBaselineDetector()
    ml_det.train_full(benign, seeds[:min(len(seeds), 500)])

    detectors = [fp_det, li_det, crs_det, ml_det]

    SAMPLES_PER_FAMILY = 100
    rng = random.Random(42)

    results = {}

    for family_name, transform in FAMILIES.items():
        # Sample 100 seeds (with replacement if needed)
        if len(seeds) >= SAMPLES_PER_FAMILY:
            sample = rng.sample(seeds, SAMPLES_PER_FAMILY)
        else:
            sample = [seeds[i % len(seeds)] for i in range(SAMPLES_PER_FAMILY)]

        # Apply obfuscation
        variants = [transform(s) for s in sample]

        # Test each detector
        family_results = {}
        for det in detectors:
            detected = sum(1 for v in variants if det.detect(v))
            family_results[det.name] = detected / len(variants) * 100
        results[family_name] = family_results

    # Summary table
    print(f"\n{'=' * 80}")
    print("Detection Rates by Obfuscation Family (100 samples each)")
    print(f"{'=' * 80}\n")

    headers = ["Obfuscation"] + [d.name for d in detectors]
    rows = []
    for family_name in FAMILIES:
        row = [family_name]
        for det in detectors:
            rate = results[family_name][det.name]
            row.append(f"{rate:.1f}%")
        rows.append(row)
    print(tabulate(rows, headers=headers, tablefmt="grid"))

    # Paper format (for tab:evasion): our detector only
    print(f"\n{'=' * 80}")
    print("Paper Table tab:evasion Format (Ours only)")
    print(f"{'=' * 80}\n")
    paper_headers = ["Obfuscation", "Detected", "Evasion Success"]
    paper_rows = []
    for family_name in FAMILIES:
        rate = results[family_name]["Ours (fingerprint)"]
        paper_rows.append([family_name, f"{rate:.1f}%", f"{100 - rate:.1f}%"])
    print(tabulate(paper_rows, headers=paper_headers, tablefmt="grid"))


if __name__ == "__main__":
    main()
