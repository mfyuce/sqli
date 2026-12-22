# Dialect-Tolerant, Parser-Free SQL Injection Defense

This repository contains the source code, attack payloads, result files, and benchmark harness for the dialect-tolerant, parser-free SQL injection (SQLi) defense framework.

This work accompanies our paper:
> **Dialect-tolerant, parser-free SQL injection defense for free-form workloads using fingerprinting and Bloom filters** (Computers & Security, 2026).

---

## Overview

Traditional SQLi defenses rely on database-specific parsers, query structure definitions, or heavy machine learning models. These approaches fail or incur unacceptable latency in modern Business Intelligence (BI) and analytics platforms (e.g., Grafana, Apache Superset, Power BI) that allow free-form queries across heterogeneous SQL dialects (e.g., PostgreSQL, Trino, MySQL, ANSI SQL).

Our defense replaces dialect-specific parsing with **lightweight lexical normalization**, collapses variable elements into stable structural templates, and enforces them using a high-performance **Bloom-filter allowlist**. 

### Key Performance Metrics
* **True Positive Rate (TPR):** `99.99%` evaluated on a composite corpus of `1,678,552` queries.
* **In-Sample False Positive Rate (FPR):** `0.000%` (Wilson 95% upper bound $\sim 2.5 \times 10^{-6}$).
* **Throughput:** Over `22,035` queries per second on a single-thread Rust microbench.
* **Core Latency:** $\sim 45\ \mu\text{s}$ for the core Rust detector, under `0.6\ \text{ms}` end-to-end as a gateway filter.

---

## Repository Structure

* **`src/`**: Core Rust implementation of the gRPC microservice (`grafana-sql-hash-populator`).
* **`proto/`**: Protocol Buffer definitions specifying the gRPC contracts between the API gateway and the detector service.
* **`bench/`**: Extensive benchmarking suite containing:
  - Dataset ingesters and assembly scripts for the `1.68M` composite corpus.
  - Baselines implementations (libinjection, OWASP CRS, TF-IDF + Logistic Regression).
  - Reproducibility scripts for the experiments in the paper.
  - A Java-based Spring Cloud Gateway filter simulation (`java_gw`).
* **`Dockerfile`**: Docker container configuration for deploying the Rust microservice.

---

## Quick Start

### 1. Build and Run the Rust Service

Prerequisites: [Rust (cargo)](https://rustup.rs/) and `protoc` (protobuf compiler).

```bash
# Build the project in release mode
cargo build --release

# Run the gRPC microservice
cargo run --release
```

The populator reads all connection settings from the environment: `MAYA_BLOOM_FILTER_SERVER` (host:port of the Bloom filter gRPC service, required), `PG_HOST` and `PG_PASS` (Grafana PostgreSQL, required), and `PG_PORT`, `PG_USER`, `PG_DB` (defaults `5432`, `postgres`, `grafana`).

### 2. Reproduce the Paper's Benchmarks

Go to the `bench` directory to download datasets, assemble the composite corpus, and run the comparative evaluations:

```bash
cd bench
pip install -r requirements.txt

# 1. Download open-access datasets
python3 download_datasets.py

# 2. Generate handcrafted SQLi payloads
python3 generate_handcrafted.py

# 3. Assemble the composite benchmark corpus
python3 assemble_corpus.py

# 4. Run the comparative benchmark against baselines (Table 9 in the paper)
python3 run_composite_benchmark.py
```

For more detailed setup options (such as ingesting the Kaggle or IEEE DataPort datasets), please refer to the [bench/README.md](bench/README.md).

---

## Data not included

The benign side of the evaluation comes from the dashboards of a production deployment. It contains internal schema names and operational queries, so it is **not distributed**. The following files are therefore absent:

| Path | Content |
|------|---------|
| `bench/data/benign.csv` | 1,874 Grafana dashboard SQL templates |
| `bench/data/composite_corpus.csv.xz`, `bench/data/benign_composite.csv.xz` | the 1.68M composite corpus and its benign split (these also embed third-party data under its own licenses) |
| `bench/data/error_analysis/libinjection_fp.csv.xz`, `owasp_crs_fp.csv.xz`, `ml_tf-idf+lr_fn.csv` | per-query error listings |

What this means for reproduction:

* The result files under `bench/data/` (aggregate counts and timings) are included unchanged.
* The malicious side can be rebuilt with `bench/download_datasets.py`, `bench/generate_handcrafted.py` and the ingest scripts.
* Scripts that read the files above need your own benign corpus, for example one collected with `COLLECT_SQL_CSV=<path> cargo run --release` against your own Grafana database. Absolute numbers will then differ from the paper.

## Commit hashes cited in the paper

The public history of this repository was replaced by a single commit in order to remove deployment-specific data. The commit hashes cited in the paper's data availability statement therefore no longer resolve here. The files they refer to are unchanged:

| Cited commit | Files |
|--------------|-------|
| `3c2c960` | `bench/data/composite_results.json` |
| `e526749` | `bench/data/membership_bench_n1.27M.json`, `bench/data/membership_bench_n25M.json` |

The `agg-aware scrub_json` refinement that the paper attributes to the `r1` branch is included here.

---

## Citation

If you use this code or corpus in your research, please cite our paper:

```bibtex
@article{Yuce2026DialectTolerant,
  title={Dialect-tolerant, parser-free SQL injection defense for free-form workloads using fingerprinting and Bloom filters},
  author={Yuce, Mehmet Fatih},
  journal={Computers \& Security},
  year={2026},
  note={In Press, Corrected Proof},
  publisher={Elsevier}
}
```

