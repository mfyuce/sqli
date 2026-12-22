#!/usr/bin/env python3
"""
Expand Grafana-collected queries by generating column combinations.

Reproduces the old ${columns} Grafana template variable behavior:
for each query with N selectable columns in the SELECT clause,
generate non-empty subsets and stream directly to output file.

Usage:
    python3 bench/expand_columns.py \
        --input  bench/data/corpus/grafana_collected.csv \
        --output bench/data/corpus/grafana_expanded.csv \
        [--max-combo-size 4]
"""

import argparse
import csv
import hashlib
import itertools
import re
import sys
from pathlib import Path


def parse_select_columns(sql: str) -> list[str]:
    """Extract top-level SELECT column expressions from a SQL query."""
    sql = sql.replace("\\n", "\n").replace("\\t", "\t")
    upper = sql.upper()

    sel_match = re.search(r'\bSELECT\b', upper)
    if not sel_match:
        return []

    start = sel_match.end()
    depth = 0
    i = start
    from_pos = None
    while i < len(upper):
        ch = sql[i]
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        elif ch == "'":
            i += 1
            while i < len(sql) and sql[i] != "'":
                i += 1
        elif depth == 0 and i + 5 <= len(upper):
            tail = upper[i:i+5]
            if tail in ('\nFROM', ' FROM', '\tFROM'):
                after = i + 5
                if after >= len(upper) or not upper[after].isalnum():
                    from_pos = i
                    break
        i += 1

    if from_pos is None:
        return []

    select_clause = sql[start:from_pos].strip()

    # Split by top-level commas
    columns = []
    current = []
    depth = 0
    in_string = False
    for ch in select_clause:
        if ch == "'" and not in_string:
            in_string = True
            current.append(ch)
        elif ch == "'" and in_string:
            in_string = False
            current.append(ch)
        elif in_string:
            current.append(ch)
        elif ch == '(':
            depth += 1
            current.append(ch)
        elif ch == ')':
            depth -= 1
            current.append(ch)
        elif ch == ',' and depth == 0:
            col = ''.join(current).strip()
            if col:
                columns.append(col)
            current = []
        else:
            current.append(ch)

    last = ''.join(current).strip()
    if last:
        columns.append(last)

    return [c for c in columns if c.strip() not in ('*', '1')]


def rebuild_select(sql: str, original_columns: list[str], selected: list[str]) -> str:
    """Replace the SELECT column list in the SQL with the selected subset."""
    sql_unesc = sql.replace("\\n", "\n").replace("\\t", "\t")
    upper = sql_unesc.upper()

    sel_match = re.search(r'\bSELECT\b', upper)
    if not sel_match:
        return sql

    start = sel_match.end()
    depth = 0
    i = start
    from_pos = None
    while i < len(upper):
        ch = sql_unesc[i]
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        elif ch == "'":
            i += 1
            while i < len(sql_unesc) and sql_unesc[i] != "'":
                i += 1
        elif depth == 0 and i + 5 <= len(upper):
            tail = upper[i:i+5]
            if tail in ('\nFROM', ' FROM', '\tFROM'):
                after = i + 5
                if after >= len(upper) or not upper[after].isalnum():
                    from_pos = i
                    break
        i += 1

    if from_pos is None:
        return sql

    new_clause = ", ".join(selected)
    rebuilt = sql_unesc[:start] + " " + new_clause + " " + sql_unesc[from_pos:]
    return rebuilt.replace("\n", "\\n").replace("\t", "\\t")


def canonicalize(sql: str) -> str:
    """Simple canonicalization matching the Rust pipeline."""
    s = sql.replace("\\n", " ").replace("\\t", " ")
    s = re.sub(r"'([^']|'')*?'", "__CONST__", s)
    s = re.sub(r'\b\d+(\.\d+)?[smhdMy]?\b', "__CONST__", s)
    s = re.sub(r'\s+', '', s).lower()
    s = s.replace("'", "").replace('"', "").replace(",", "")
    s = s.replace("-", "").replace("+", "").replace("*", "")
    while "__const____const__" in s:
        s = s.replace("__const____const__", "__const__")
    return s


def main():
    parser = argparse.ArgumentParser(description="Expand queries with column combinations")
    parser.add_argument("--input", type=Path,
                        default=Path("bench/data/corpus/grafana_collected.csv"))
    parser.add_argument("--output", type=Path,
                        default=Path("bench/data/corpus/grafana_expanded.csv"))
    parser.add_argument("--max-combo-size", type=int, default=4,
                        help="Max columns per combination (limits 2^N explosion)")
    args = parser.parse_args()

    # Read distinct raw SQLs
    print("Reading input...")
    seen_raw = set()
    templates = []  # (raw_sql, concrete_sql)
    with open(args.input, newline="", encoding="utf-8") as f:
        reader = csv.reader(f, delimiter="\t")
        header = next(reader)
        for row in reader:
            if len(row) >= 4:
                raw = row[0]
                if raw not in seen_raw:
                    seen_raw.add(raw)
                    templates.append((raw, row[1]))

    print(f"  {len(templates)} distinct raw SQL templates")

    # Stream expanded queries directly to file (no RAM dedup)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    total_written = 0
    buffer = []
    BUFFER_SIZE = 50_000

    with open(args.output, "w", newline="", encoding="utf-8") as fout:
        writer = csv.writer(fout, delimiter="\t")
        writer.writerow(["raw_sql", "concrete_sql", "canonical", "fingerprint"])

        def flush():
            nonlocal buffer
            for row in buffer:
                writer.writerow(row)
            buffer = []

        for idx, (raw_sql, concrete_sql) in enumerate(templates):
            columns = parse_select_columns(raw_sql)

            if len(columns) <= 1:
                # No expansion possible: write original
                canon = canonicalize(raw_sql)
                fp = hashlib.sha256(canon.encode()).hexdigest()
                buffer.append([raw_sql, concrete_sql, canon, fp])
                total_written += 1
            else:
                # Generate combinations
                max_r = min(len(columns), args.max_combo_size)
                for r in range(1, max_r + 1):
                    for combo in itertools.combinations(columns, r):
                        new_raw = rebuild_select(raw_sql, columns, list(combo))
                        canon = canonicalize(new_raw)
                        fp = hashlib.sha256(canon.encode()).hexdigest()
                        buffer.append([new_raw, concrete_sql, canon, fp])
                        total_written += 1

                        if len(buffer) >= BUFFER_SIZE:
                            flush()
                            print(f"  Progress: template {idx+1}/{len(templates)}, "
                                  f"written {total_written:,}", flush=True)

            if len(buffer) >= BUFFER_SIZE:
                flush()
                print(f"  Progress: template {idx+1}/{len(templates)}, "
                      f"written {total_written:,}", flush=True)

        flush()

    print(f"\n  Total written: {total_written:,} queries")
    print(f"  Output: {args.output}")
    print(f"  Note: run 'sort -t$'\\t' -k3 -u {args.output} > deduped.csv' to remove canonical duplicates")


if __name__ == "__main__":
    main()
