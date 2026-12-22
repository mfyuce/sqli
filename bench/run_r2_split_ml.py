#!/usr/bin/env python3
"""
R2-5(b): ML baseline (TF-IDF + LR) under the source-disjoint split protocol.

Pairs with run_r2_split.py to give Reviewer #2's requested comparable-split
comparison: both ML and our system are trained/seeded on grafana benign only,
then evaluated on the held-out non-grafana benign sources plus held-out 20%
of the malicious corpus.

Protocol:
- Train ML baseline (TF-IDF char n-grams + Logistic Regression) on:
    * a subsample of grafana benign (size cap for tractability; preserves
      template diversity since grafana traffic is highly repetitive)
    * 80% stratified-random split of the malicious corpus (seed=42)
- Test ML baseline on:
    * ALL non-grafana benign (39,611 rows)
    * Held-out 20% of malicious (~29K rows)
- Report TP/FP/TN/FN + Wilson 95% CIs

Output:
- bench/data/r2_split_ml_results.json
"""

import csv
import json
import math
import sys
import time
import lzma
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import numpy as np
from detectors.ml_baseline import MLBaselineDetector

csv.field_size_limit(sys.maxsize)

CORPUS_XZ = Path(__file__).parent / "data" / "composite_corpus.csv.xz"
OUT_JSON = Path(__file__).parent / "data" / "r2_split_ml_results.json"

SEED_BENIGN_SOURCES = {"grafana"}
SPLIT_SEED = 42
TRAIN_FRAC_MAL = 0.80
GRAFANA_SAMPLE_CAP = 200_000  # tractability cap for TF-IDF training


def wilson(x: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = x / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    margin = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def main():
    log(f"Pass 1: streaming corpus from {CORPUS_XZ}...")
    grafana_benign = []
    non_grafana_benign = []
    malicious = []

    n_total = 0
    with lzma.open(CORPUS_XZ, "rt", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sql = row["sql"].strip()
            if not sql:
                continue
            label = row["label"]
            source = row["source"]
            if label == "benign":
                if source in SEED_BENIGN_SOURCES:
                    grafana_benign.append(sql)
                else:
                    non_grafana_benign.append(sql)
            else:
                malicious.append(sql)
            n_total += 1
            if n_total % 200_000 == 0:
                log(f"  read {n_total} rows")

    log(f"  total: {n_total}")
    log(f"  grafana benign: {len(grafana_benign)}")
    log(f"  non-grafana benign: {len(non_grafana_benign)}")
    log(f"  malicious: {len(malicious)}")

    rng = np.random.RandomState(SPLIT_SEED)

    # Subsample grafana for tractable TF-IDF training
    if len(grafana_benign) > GRAFANA_SAMPLE_CAP:
        idx = rng.choice(len(grafana_benign), GRAFANA_SAMPLE_CAP, replace=False)
        grafana_train = [grafana_benign[i] for i in sorted(idx)]
        sampled = True
    else:
        grafana_train = grafana_benign
        sampled = False
    log(f"  grafana train sample: {len(grafana_train)} (sampled={sampled})")

    # 80/20 stratified random split on malicious
    n_mal = len(malicious)
    perm = rng.permutation(n_mal)
    n_train = int(TRAIN_FRAC_MAL * n_mal)
    mal_train = [malicious[i] for i in perm[:n_train]]
    mal_test = [malicious[i] for i in perm[n_train:]]
    log(f"  mal train: {len(mal_train)}, mal test: {len(mal_test)}")

    # Train ML
    log("Pass 2: training MLBaselineDetector (TF-IDF char n-grams + LR)...")
    t0 = time.time()
    det = MLBaselineDetector()
    det.train_full(grafana_train, mal_train)
    log(f"  trained in {time.time() - t0:.1f}s")

    # Evaluate on non-grafana benign + 20% held-out malicious
    log("Pass 3: evaluating on held-out non-grafana benign + 20% held-out malicious...")
    t0 = time.time()

    # Batched predict for speed
    BATCH = 1024
    tp = fp = tn = fn = 0

    def predict_batch(texts):
        if not texts:
            return []
        return det.pipeline.predict(texts)

    # non-grafana benign
    for i in range(0, len(non_grafana_benign), BATCH):
        batch = non_grafana_benign[i:i + BATCH]
        preds = predict_batch(batch)
        for p in preds:
            if int(p) == 1:
                fp += 1
            else:
                tn += 1
        if (i // BATCH) % 20 == 0:
            log(f"  eval benign {i + len(batch)}/{len(non_grafana_benign)}")

    # held-out malicious
    for i in range(0, len(mal_test), BATCH):
        batch = mal_test[i:i + BATCH]
        preds = predict_batch(batch)
        for p in preds:
            if int(p) == 1:
                tp += 1
            else:
                fn += 1
        if (i // BATCH) % 20 == 0:
            log(f"  eval mal {i + len(batch)}/{len(mal_test)}")

    log(f"  evaluated in {time.time() - t0:.1f}s")

    benign_eval = tn + fp
    malicious_eval = tp + fn
    benign_block_fpr = fp / benign_eval if benign_eval else 0.0
    malicious_allow_fnr = fn / malicious_eval if malicious_eval else 0.0
    tpr = tp / malicious_eval if malicious_eval else 0.0
    fpr_lo, fpr_hi = wilson(fp, benign_eval)
    fnr_lo, fnr_hi = wilson(fn, malicious_eval)
    tpr_lo, tpr_hi = wilson(tp, malicious_eval)

    result = {
        "protocol": "R2-5(b): ML baseline (TF-IDF char n-grams + LR) under source-disjoint split",
        "split_seed": SPLIT_SEED,
        "train_frac_malicious": TRAIN_FRAC_MAL,
        "grafana_sample_cap": GRAFANA_SAMPLE_CAP,
        "seed_sources": sorted(SEED_BENIGN_SOURCES),
        "counts": {
            "grafana_total": len(grafana_benign),
            "grafana_train_sample": len(grafana_train),
            "non_grafana_benign_eval": len(non_grafana_benign),
            "malicious_total": n_mal,
            "malicious_train": len(mal_train),
            "malicious_test": len(mal_test),
        },
        "row_weighted_ml": {
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "benign_eval": benign_eval, "malicious_eval": malicious_eval,
            "tpr": tpr, "tpr_ci95": [tpr_lo, tpr_hi],
            "benign_block_fpr": benign_block_fpr, "fpr_ci95": [fpr_lo, fpr_hi],
            "malicious_allow_fnr": malicious_allow_fnr, "fnr_ci95": [fnr_lo, fnr_hi],
        },
    }
    OUT_JSON.write_text(json.dumps(result, indent=2))

    print()
    print("=== R2-5(b): ML baseline cross-tenant split (TF-IDF + LR) ===")
    print(f"  Train: {len(grafana_train)} grafana benign + {len(mal_train)} malicious")
    print(f"  Test : {len(non_grafana_benign)} non-grafana benign + {len(mal_test)} held-out malicious")
    print()
    print(f"  TPR              : {tpr*100:.4f}%  [95% CI {tpr_lo*100:.4f} - {tpr_hi*100:.4f}]  ({tp}/{malicious_eval})")
    print(f"  benign-block FPR : {benign_block_fpr*100:.4f}%  [95% CI {fpr_lo*100:.4f} - {fpr_hi*100:.4f}]  ({fp}/{benign_eval})")
    print(f"  mal-allow   FNR  : {malicious_allow_fnr*100:.4f}%  [95% CI {fnr_lo*100:.4f} - {fnr_hi*100:.4f}]  ({fn}/{malicious_eval})")
    print(f"\nResults written to {OUT_JSON}")


if __name__ == "__main__":
    main()
