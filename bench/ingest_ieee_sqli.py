#!/usr/bin/env python3
"""
Ingest the IEEE DataPort SQL Injection Detection Dataset.

The dataset is subscription-gated, so this script expects the CSV to
already exist on disk (for example at
`bench/data/corpus/SQL_Injection_Detection_Dataset.csv`). Paper citation:
DOI 10.21227/qqtb-1803. The dataset header is `Query,Label` where
Label=1 means malicious SQL injection and Label=0 means benign.

This script normalizes the file into the corpus schema used elsewhere in
`bench/data/corpus/*.csv`:

    sql,source,label

Labels are passed through `bench.sql_filter` so non-SQL noise (empty
rows, doc comments, stray tokens from broken multi-line parsing) is
dropped. Typical yield: ~244,000 rows in, ~220,000 rows out.

Usage:
    python3 bench/ingest_ieee_sqli.py \
        --input  bench/data/corpus/SQL_Injection_Detection_Dataset.csv \
        --output bench/data/corpus/ieee_sqli.csv
"""

import argparse
import csv
import sys
from pathlib import Path

try:
    from bench.sql_filter import is_sql_statement, is_sql_or_payload
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from sql_filter import is_sql_statement, is_sql_or_payload


DEFAULT_INPUT = Path("bench/data/corpus/SQL_Injection_Detection_Dataset.csv")
DEFAULT_OUTPUT = Path("bench/data/corpus/ieee_sqli.csv")


def normalize_label(raw: str) -> str | None:
    raw = (raw or "").strip().lower()
    if raw in ("1", "1.0"):
        return "malicious"
    if raw in ("0", "0.0"):
        return "benign"
    return None


def main():
    ap = argparse.ArgumentParser(description="Ingest IEEE DataPort SQLi CSV")
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    ap.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    ap.add_argument("--source", type=str, default="ieee_dataport",
                    help="Value for the 'source' column in the output CSV")
    args = ap.parse_args()

    if not args.input.exists():
        print(f"ERROR: {args.input} not found. Download the IEEE DataPort "
              f"SQL Injection Detection Dataset "
              f"(https://ieee-dataport.org/documents/sql-injection-detection-dataset) "
              f"and place the CSV at {args.input}.", file=sys.stderr)
        sys.exit(1)

    csv.field_size_limit(10_000_000)
    total = 0
    kept = 0
    dropped_noise = 0
    dropped_bad_label = 0
    counts = {"benign": 0, "malicious": 0}

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.input, encoding="utf-8", errors="replace", newline="") as fin, \
            open(args.output, "w", encoding="utf-8", newline="") as fout:
        reader = csv.DictReader(fin)
        writer = csv.DictWriter(
            fout,
            fieldnames=["sql", "source", "label"],
            quoting=csv.QUOTE_ALL,
        )
        writer.writeheader()

        for row in reader:
            total += 1
            sql = (row.get("Query") or "").strip()
            label = normalize_label(row.get("Label", ""))
            if not sql:
                dropped_noise += 1
                continue
            if label is None:
                dropped_bad_label += 1
                continue
            if label == "benign":
                if not is_sql_statement(sql):
                    dropped_noise += 1
                    continue
            else:
                if not is_sql_or_payload(sql):
                    dropped_noise += 1
                    continue
            writer.writerow({
                "sql": sql,
                "source": args.source,
                "label": label,
            })
            counts[label] += 1
            kept += 1

    print(f"Read {total} rows from {args.input}")
    print(f"Dropped {dropped_noise} noise rows, {dropped_bad_label} bad-label rows")
    print(f"Wrote {kept} rows to {args.output}")
    print(f"  benign:    {counts['benign']:,}")
    print(f"  malicious: {counts['malicious']:,}")


if __name__ == "__main__":
    main()
