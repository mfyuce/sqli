#!/usr/bin/env python3
"""
Assemble the composite corpus (Experiment 1) from individual dataset files.

Combines:
  - Grafana production queries (benign, balanced 1.5M)
  - TPC-H/DS/SSB/YCSB templates (benign)
  - SQLMap payloads (malicious)
  - CSIC 2010 (mixed)
  - Public SQLi payloads (malicious)

Output: bench/data/composite_corpus.csv  (columns: sql, source, label)

Usage:
    python3 bench/assemble_corpus.py [--grafana-limit 1500000]
"""

import argparse
import csv
import random
import sys
from pathlib import Path

CORPUS_DIR = Path("bench/data/corpus")
OUTPUT = Path("bench/data/composite_corpus.csv")


def load_tsv_raw_sql(path: Path, source: str, label: str, limit: int = 0) -> list[dict]:
    """Load raw_sql column from TSV (grafana_collected/expanded format)."""
    rows = []
    seen = set()
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.reader(f, delimiter="\t")
        next(reader)  # skip header
        for row in reader:
            if len(row) >= 1:
                sql = row[0].replace("\\n", "\n").replace("\\t", "\t").strip()
                if sql and sql not in seen:
                    seen.add(sql)
                    rows.append({"sql": sql, "source": source, "label": label})
                    if limit and len(rows) >= limit:
                        break
    return rows


def load_csv_dataset(path: Path) -> list[dict]:
    """Load a CSV with sql,source,label columns."""
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sql = row.get("sql", "").strip()
            if sql:
                rows.append({
                    "sql": sql,
                    "source": row.get("source", path.stem),
                    "label": row.get("label", "benign"),
                })
    return rows


def main():
    parser = argparse.ArgumentParser(description="Assemble composite corpus")
    parser.add_argument("--grafana-limit", type=int, default=1_500_000,
                        help="Max Grafana queries to include (default 1.5M)")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()

    all_rows = []

    # 1. Grafana production queries (benign)
    grafana_file = CORPUS_DIR / "grafana_corpus_1.5M.csv"
    if grafana_file.exists():
        print(f"Loading Grafana ({grafana_file})...")
        grafana = load_tsv_raw_sql(grafana_file, "grafana", "benign", limit=args.grafana_limit)
        print(f"  {len(grafana):,} queries")
        all_rows.extend(grafana)
    else:
        print(f"  SKIP: {grafana_file} not found")

    # 2. TPC-H templates (benign)
    for name in ["tpch_templates.csv", "tpcds_templates.csv", "ssb_templates.csv", "ycsb_templates.csv"]:
        path = CORPUS_DIR / name
        if path.exists():
            rows = load_csv_dataset(path)
            print(f"  {name}: {len(rows)} queries")
            all_rows.extend(rows)

    # 3. SQLMap payloads (malicious)
    path = CORPUS_DIR / "sqlmap_payloads.csv"
    if path.exists():
        rows = load_csv_dataset(path)
        print(f"  sqlmap: {len(rows)} queries")
        all_rows.extend(rows)

    # 4. CSIC 2010 (mixed benign/malicious)
    path = CORPUS_DIR / "csic2010.csv"
    if path.exists():
        rows = load_csv_dataset(path)
        print(f"  csic2010: {len(rows)} queries")
        all_rows.extend(rows)

    # 5. Public SQLi payloads (malicious)
    path = CORPUS_DIR / "public_sqli_payloads.csv"
    if path.exists():
        rows = load_csv_dataset(path)
        print(f"  public_sqli: {len(rows)} queries")
        all_rows.extend(rows)

    # 6. DVWA-style payloads (SecLists + PayloadsAllTheThings + foospidy)
    path = CORPUS_DIR / "dvwa_payloads.csv"
    if path.exists():
        rows = load_csv_dataset(path)
        print(f"  dvwa_payloads: {len(rows)} queries")
        all_rows.extend(rows)

    # 7. Handcrafted SQLi generator (5.4K deterministic payloads incl.
    #    Trino raw_query table-function envelope attacks)
    path = CORPUS_DIR / "handcrafted_sqli.csv"
    if path.exists():
        rows = load_csv_dataset(path)
        print(f"  handcrafted: {len(rows)} queries")
        all_rows.extend(rows)

    # 8. IEEE DataPort SQL Injection Detection Dataset (DOI 10.21227/qqtb-1803),
    #    ingested via bench/ingest_ieee_sqli.py after manual download.
    path = CORPUS_DIR / "ieee_sqli.csv"
    if path.exists():
        rows = load_csv_dataset(path)
        print(f"  ieee_sqli: {len(rows)} queries")
        all_rows.extend(rows)

    # 9. Kaggle SQL Injection Dataset (sajid576), ingested via
    #    bench/ingest_ieee_sqli.py --source kaggle_sajid576.
    path = CORPUS_DIR / "kaggle_sqli.csv"
    if path.exists():
        rows = load_csv_dataset(path)
        print(f"  kaggle_sqli: {len(rows)} queries")
        all_rows.extend(rows)

    # 10. CSE-CIC-IDS2018 DVWA SQLi payloads extracted from the Feb 22/23
    #     attack-day pcaps via bench/ingest_cicids2018.py. Small (~21 rows)
    #     but included for citation diversity.
    path = CORPUS_DIR / "cicids2018_sqli.csv"
    if path.exists():
        rows = load_csv_dataset(path)
        print(f"  cicids2018_sqli: {len(rows)} queries")
        all_rows.extend(rows)

    # 11. (removed) LogHub: the dataset is Android/system log templates,
    #     not SQL. Keeping it polluted the benign set with ~33K non-SQL rows.

    # Shuffle
    random.seed(42)
    random.shuffle(all_rows)

    # Summary
    benign = sum(1 for r in all_rows if r["label"] == "benign")
    malicious = sum(1 for r in all_rows if r["label"] == "malicious")
    print(f"\n{'='*50}")
    print(f"Total:     {len(all_rows):,}")
    print(f"  Benign:    {benign:,}")
    print(f"  Malicious: {malicious:,}")
    print(f"{'='*50}")

    # Write
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["sql", "source", "label"])
        writer.writeheader()
        writer.writerows(all_rows)

    print(f"\nWritten to {args.output}")
    print(f"File size: {args.output.stat().st_size / 1024 / 1024:.1f} MB")


if __name__ == "__main__":
    main()
