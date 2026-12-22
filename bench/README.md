# SQLi Detection Benchmark

> The production benign data is not distributed. See "Data not included" in the top-level README before running the scripts.

Reproducible comparison of SQL injection detection approaches on the same corpus.
Accompanies the paper: *"Dialect-Agnostic and Free-Form SQL Injection Defense Using Fingerprinting and Bloom Filters"* (Computers & Security, COSE-D-25-06362).

## Quick Start

```bash
pip install -r requirements.txt
python run_benchmark.py     # Main comparison (TPR/FPR/accuracy/latency)
python run_evasion.py       # Semantic evasion resilience test
```

## Detectors

| Detector | Type | Training | Description |
|----------|------|----------|-------------|
| **Ours (fingerprint)** | Allowlist | Benign corpus | Regex canonicalization + SHA-256 + allowlist lookup |
| **libinjection** | Fingerprint | None | Industry-standard C library for SQLi fingerprint detection |
| **OWASP CRS** | Regex rules | None | ModSecurity Core Rule Set SQLi patterns (offline, no WAF overhead) |
| **ML (TF-IDF+LR)** | Machine learning | Full corpus | TF-IDF character n-grams + logistic regression |

## Data

- `data/benign.csv`: **not included** (production dashboard SQL, see the top-level README). Supply your own file with columns `sql,source`
- `data/malicious.csv`: 319 attack payloads (294 sqlmap + 25 handcrafted)
- `data/semantic_evasion.csv`: 20 structurally-valid queries with malicious intent

### Extending the corpus

Add rows to the CSV files. Format:
- benign: `sql,source`
- malicious: `sql,source,category`
- evasion: `sql,category,description`

## Reproducing the composite corpus

The composite benchmark (Experiment 1 in the paper) runs on a 1.5M-query
mixed corpus assembled from public datasets and a generator. Everything
below runs without authentication so anyone can reproduce the numbers.

```bash
# 1. Pull the public datasets (SQLMap, CSIC 2010, fuzzdb, PayloadsAllTheThings,
#    SecLists, payload-box, foospidy, TPC-H/DS/SSB/YCSB templates).
python3 bench/download_datasets.py

# 2. Generate the handcrafted SQLi corpus (~5,400 payloads including raw_query
#    table-function envelope attacks). Deterministic seed = 42.
python3 bench/generate_handcrafted.py

# 3. Assemble the composite corpus (benign + malicious, shuffled).
python3 bench/assemble_corpus.py

# 4. Run every detector across every language binding.
python3 bench/run_composite_benchmark.py
```

### Dataset sources

All downloads are plain HTTPS, no login required:

| Dataset | Source URL | Notes |
|---------|------------|-------|
| SQLMap payloads | `github.com/sqlmapproject/sqlmap` | XML payload files under `xml/payloads/` |
| CSIC 2010 | `gitlab.fing.edu.uy/gsi/web-application-attacks-datasets` | Normal + anomalous HTTP traffic |
| fuzzdb SQLi | `github.com/fuzzdb-project/fuzzdb` | `attack/sql-injection/detect/*` |
| PayloadsAllTheThings | `github.com/swisskyrepo/PayloadsAllTheThings` | `SQL Injection/Intruder/*` |
| SecLists SQLi | `github.com/danielmiessler/SecLists` | `Fuzzing/Databases/SQLi/*` |
| payload-box list | `github.com/payload-box/sql-injection-payload-list` | Dialect-specific payloads |
| foospidy payloads | `github.com/foospidy/payloads` | `other/sqli/libinjection-bypasses.txt` and more |
| TPC-H / TPC-DS / SSB / YCSB | `tpc.org` templates + `databricks/tpcds-kit` | 22 + 99 + 13 + 8 query templates |
| Grafana production dashboards | your own deployment | ~1.49M queries collected via `COLLECT_SQL_CSV=... cargo run --release` |

### Optional larger datasets

These sources can be added to enlarge the malicious corpus. None are
required to reproduce the core numbers, but they are what makes the
composite benchmark in the paper match the full `tab:datasets` claim.

**Kaggle SQL Injection Dataset** (`sajid576/sql-injection-dataset`, free
Kaggle account, one-click download):

```bash
# 1. Download the zip from kaggle.com and extract it into bench/data/corpus/
unzip bench/data/corpus/sql-injection-dataset_kaggle_archive.zip \
    -d bench/data/corpus/
# 2. Normalize into sql,source,label schema
python3 bench/ingest_ieee_sqli.py \
    --input  bench/data/corpus/Modified_SQL_Dataset.csv \
    --output bench/data/corpus/kaggle_sqli.csv \
    --source kaggle_sajid576
```

30,920 rows total, ~10,272 malicious after the non-SQL filter drops
noise rows.

**IEEE DataPort SQL Injection Detection Dataset**
(DOI `10.21227/qqtb-1803`, subscription required):

```bash
# 1. Manually download the CSV from
#    https://ieee-dataport.org/documents/sql-injection-detection-dataset
#    Save as bench/data/corpus/SQL_Injection_Detection_Dataset.csv
# 2. Normalize
python3 bench/ingest_ieee_sqli.py
```

244,068 rows total, ~126,806 malicious after filtering. The `benign`
class in IEEE is a mix of SQL and plain user-input strings; the ingester
drops the latter via `bench.sql_filter.is_sql_statement()`.

**CSE-CIC-IDS2018 web attack subset** (free, AWS Open Data, no auth, but
**large**: ~55 GiB per attack day, ~110 GiB for both):

```bash
# 1. Sync only the SQL-injection attack days (Thu-22-02 + Fri-23-02).
#    The --cic flag is opt-in; the default run skips this step.
python3 bench/download_datasets.py --cic
# Equivalent raw command, in case you want to sync a single day:
aws s3 sync --no-sign-request \
    "s3://cse-cic-ids2018/Original Network Traffic and Log data/Friday-23-02-2018" \
    ./bench/data/corpus/cse-cic-ids2018/Friday-23-02-2018

# 2. Extract HTTP request bodies inside the documented SQLi attack
#    windows, URL-decode, and keep only strings that pass
#    is_sql_or_payload(). Produces bench/data/corpus/cicids2018_sqli.csv.
python3 bench/ingest_cicids2018.py

# 3. Reclaim disk once extraction is done.
rm -rf bench/data/corpus/cse-cic-ids2018
```

Only `Thursday-22-02-2018` and `Friday-23-02-2018` contain SQL
injection traffic. All other days in the bucket are DoS/DDoS/brute-force
/infiltration/botnet and contribute nothing to a SQLi benchmark, so
`bench/ingest_cicids2018.py` only looks at those two subtrees.

Drop whatever you download into `bench/data/corpus/` with the
`sql,source,label` schema and re-run `python3 bench/assemble_corpus.py`.

## How It Works

### Our approach (fingerprint allowlist)
1. **Canonicalize**: regex-based literal abstraction (strings, numbers, UUIDs, booleans, timestamps, arrays, casts turn into `__CONST__`)
2. **Normalize**: collapse whitespace, lowercase, strip punctuation
3. **Hash**: SHA-256 of canonical form
4. **Decide**: if hash is in allowlist ALLOW, else BLOCK

This is a Python port of the Rust pipeline in `src/main.rs` and the Java pipeline in the API gateway.

### Benchmark metrics
- **TPR** (True Positive Rate): % of malicious queries correctly flagged
- **FPR** (False Positive Rate): % of benign queries incorrectly flagged
- **Accuracy**: overall correct classification rate
- **Latency**: average per-query processing time
