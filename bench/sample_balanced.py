#!/usr/bin/env python3
"""
Create a balanced 1.5M corpus from the expanded file.

Strategy: sample evenly across base templates so no single template
dominates the corpus. Each template gets a fair share of combinations.

Usage:
    python3 bench/sample_balanced.py \
        --input bench/data/corpus/grafana_expanded.csv \
        --output bench/data/corpus/grafana_corpus_1.5M.csv \
        --target 1500000
"""

import argparse
import csv
import random
import re
import sys
from collections import defaultdict
from pathlib import Path


def extract_base_template(raw_sql: str) -> str:
    """Extract a base template signature by removing column list from SELECT."""
    s = raw_sql.replace("\\n", " ").replace("\\t", " ")
    # Remove everything between SELECT and FROM to get the base structure
    s = re.sub(r'(?i)\bSELECT\b.*?\bFROM\b', 'SELECT ... FROM', s, count=1)
    # Normalize whitespace
    s = re.sub(r'\s+', ' ', s).strip().lower()
    return s


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path,
                        default=Path("bench/data/corpus/grafana_expanded.csv"))
    parser.add_argument("--output", type=Path,
                        default=Path("bench/data/corpus/grafana_corpus_1.5M.csv"))
    parser.add_argument("--target", type=int, default=1_500_000)
    args = parser.parse_args()

    # Pass 1: group line numbers by base template
    print("Pass 1: Indexing templates...")
    template_lines = defaultdict(list)  # template_sig -> [line_number]

    with open(args.input, newline="", encoding="utf-8") as f:
        reader = csv.reader(f, delimiter="\t")
        header = next(reader)
        for i, row in enumerate(reader):
            if len(row) >= 4:
                sig = extract_base_template(row[0])
                template_lines[sig].append(i)
            if (i + 1) % 500_000 == 0:
                print(f"  Indexed {i+1:,} rows, {len(template_lines)} templates", flush=True)

    num_templates = len(template_lines)
    total_rows = sum(len(v) for v in template_lines.values())
    print(f"  {total_rows:,} total rows across {num_templates} templates")

    # Fair allocation: each template gets a share, smallest first
    random.seed(42)
    selected_lines = set()

    sorted_templates = sorted(template_lines.items(), key=lambda x: len(x[1]))

    remaining = args.target
    templates_left = num_templates

    for sig, lines in sorted_templates:
        quota = remaining // templates_left
        if len(lines) <= quota:
            selected_lines.update(lines)
            remaining -= len(lines)
        else:
            selected_lines.update(random.sample(lines, quota))
            remaining -= quota
        templates_left -= 1

    print(f"  Selected {len(selected_lines):,} rows")

    # Pass 2: read and write selected rows
    print("Pass 2: Writing output...")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with open(args.input, newline="", encoding="utf-8") as fin, \
         open(args.output, "w", newline="", encoding="utf-8") as fout:

        reader = csv.reader(fin, delimiter="\t")
        writer = csv.writer(fout, delimiter="\t")
        header = next(reader)
        writer.writerow(header)

        for i, row in enumerate(reader):
            if i in selected_lines:
                writer.writerow(row)
                written += 1
                if written % 500_000 == 0:
                    print(f"  Written {written:,}", flush=True)

    print(f"\n  Total written: {written:,}")
    print(f"  Output: {args.output}")

    # Stats
    print(f"\n  Template distribution in output:")
    with open(args.output, newline="", encoding="utf-8") as f:
        reader = csv.reader(f, delimiter="\t")
        next(reader)
        out_templates = defaultdict(int)
        for row in reader:
            if len(row) >= 1:
                sig = extract_base_template(row[0])
                out_templates[sig] += 1

    sizes = sorted(out_templates.values(), reverse=True)
    print(f"    Templates: {len(out_templates)}")
    print(f"    Largest: {sizes[0]:,}")
    print(f"    Smallest: {sizes[-1]:,}")
    print(f"    Median: {sizes[len(sizes)//2]:,}")


if __name__ == "__main__":
    main()
