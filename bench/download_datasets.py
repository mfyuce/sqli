#!/usr/bin/env python3
"""
Download public datasets for the composite corpus (Table: Evaluation datasets).

Datasets fall into three categories:
  1. AUTO  - can be downloaded and extracted automatically
  2. GEN   - need a generator tool (TPC-DS, TPC-H, SSB, YCSB)
  3. MANUAL - require login or are from internal deployment

Usage:
    python3 bench/download_datasets.py [--output-dir bench/data/corpus]
"""

import argparse
import csv
import glob
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path


OUTPUT_DIR = Path("bench/data/corpus")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def download(url: str, dest: Path, desc: str = ""):
    """Download a file with progress indication."""
    print(f"  Downloading {desc or url} ...")
    try:
        urllib.request.urlretrieve(url, dest)
        print(f"  -> {dest} ({dest.stat().st_size / 1024:.0f} KB)")
        return True
    except Exception as e:
        print(f"  ERROR: {e}")
        return False


def save_csv(sqls: list[dict], path: Path):
    """Save list of {sql, source, label} dicts to CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["sql", "source", "label"])
        w.writeheader()
        w.writerows(sqls)
    print(f"  -> Saved {len(sqls)} queries to {path}")


# Shared SQL/payload filters: keep non-SQL out of downloaded corpora.
try:
    from bench.sql_filter import is_sql_statement, is_sql_or_payload
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from sql_filter import is_sql_statement, is_sql_or_payload


_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def strip_sql_comments(sql: str) -> str:
    """Strip -- line comments and /* */ block comments, preserving structure."""
    sql = _BLOCK_COMMENT_RE.sub(" ", sql)
    sql = _LINE_COMMENT_RE.sub("", sql)
    return sql


def filter_benign(rows: list[dict]) -> list[dict]:
    """Drop entries that do not start with a SQL verb."""
    return [r for r in rows if is_sql_statement(r["sql"])]


def filter_malicious(rows: list[dict]) -> list[dict]:
    """Drop entries that are neither SQL nor SQL injection payloads."""
    return [r for r in rows if is_sql_or_payload(r["sql"])]


# ---------------------------------------------------------------------------
# 1. SQLMap payloads (from GitHub)
# ---------------------------------------------------------------------------

def download_sqlmap_payloads(out_dir: Path):
    """Extract SQLi payloads from sqlmap's XML payload files."""
    print("\n[1/8] SQLMap Payload Corpus")
    repo_url = "https://github.com/sqlmapproject/sqlmap/archive/refs/heads/master.zip"

    with tempfile.TemporaryDirectory() as tmp:
        zpath = Path(tmp) / "sqlmap.zip"
        if not download(repo_url, zpath, "sqlmap repo"):
            return

        sqls = []
        with zipfile.ZipFile(zpath) as zf:
            # Extract payload XML files
            for name in zf.namelist():
                if "/xml/payloads/" in name and name.endswith(".xml"):
                    content = zf.read(name).decode("utf-8", errors="replace")
                    # Extract <payload> and <vector> tag contents (plain XML, not CDATA)
                    for tag in ("payload", "vector", "comment", "suffix", "prefix"):
                        for match in re.findall(
                            rf"<{tag}>(.*?)</{tag}>", content, re.DOTALL
                        ):
                            payload = match.strip()
                            if payload and len(payload) > 3:
                                sqls.append({
                                    "sql": payload,
                                    "source": "sqlmap",
                                    "label": "malicious"
                                })

        # Deduplicate
        seen = set()
        unique = []
        for s in sqls:
            if s["sql"] not in seen:
                seen.add(s["sql"])
                unique.append(s)

        # Drop XML doc blobs and non-payload noise
        unique = filter_malicious(unique)
        save_csv(unique, out_dir / "sqlmap_payloads.csv")


# ---------------------------------------------------------------------------
# 2. CSIC 2010 HTTP Dataset
# ---------------------------------------------------------------------------

def download_csic2010(out_dir: Path):
    """Download CSIC 2010 HTTP dataset and extract SQL-like payloads."""
    print("\n[2/8] CSIC 2010 HTTP Dataset")
    # Multiple known mirrors
    urls = [
        "https://gitlab.fing.edu.uy/gsi/web-application-attacks-datasets/-/raw/master/csic_2010/normalTrafficTraining.txt",
        "https://gitlab.fing.edu.uy/gsi/web-application-attacks-datasets/-/raw/master/csic_2010/anomalousTrafficTest.txt",
    ]

    sqls = []
    with tempfile.TemporaryDirectory() as tmp:
        for i, url in enumerate(urls):
            fname = Path(tmp) / f"csic_{i}.txt"
            label = "benign" if "normal" in url else "malicious"
            if not download(url, fname, f"CSIC 2010 ({'normal' if label == 'benign' else 'anomalous'})"):
                print("  MANUAL: Download CSIC 2010 from https://www.isi.csic.es/dataset/")
                return

            content = fname.read_text(encoding="utf-8", errors="replace")
            for line in content.split("\n"):
                line = line.strip()
                if not line:
                    continue
                # Accept only entries that contain SQL or SQL-injection payloads
                # (checked via URL-decoded form inside is_sql_or_payload)
                if is_sql_or_payload(line):
                    sqls.append({"sql": line, "source": "csic2010", "label": label})

    if sqls:
        save_csv(sqls, out_dir / "csic2010.csv")
    else:
        print("  No SQL payloads extracted; dataset may need manual processing")


# ---------------------------------------------------------------------------
# 3. TPC-H queries (22 standard analytical queries, expanded with params)
# ---------------------------------------------------------------------------

def generate_tpch_queries(out_dir: Path):
    """Generate TPC-H style queries with parameter variations."""
    print("\n[3/8] TPC-H Analytical SQL Workload")

    # The 22 TPC-H query templates
    templates = [
        "SELECT l_returnflag, l_linestatus, SUM(l_quantity) AS sum_qty, SUM(l_extendedprice) AS sum_base_price FROM lineitem WHERE l_shipdate <= DATE '__CONST__' GROUP BY l_returnflag, l_linestatus ORDER BY l_returnflag, l_linestatus",
        "SELECT s_acctbal, s_name, n_name, p_partkey, p_mfgr, s_address, s_phone, s_comment FROM part, supplier, partsupp, nation, region WHERE p_partkey = ps_partkey AND s_suppkey = ps_suppkey AND p_size = __CONST__ AND p_type LIKE '%__CONST__' AND s_nationkey = n_nationkey AND n_regionkey = r_regionkey AND r_name = '__CONST__' AND ps_supplycost = (SELECT MIN(ps_supplycost) FROM partsupp, supplier, nation, region WHERE p_partkey = ps_partkey AND s_suppkey = ps_suppkey AND s_nationkey = n_nationkey AND n_regionkey = r_regionkey AND r_name = '__CONST__') ORDER BY s_acctbal DESC, n_name, s_name, p_partkey LIMIT __CONST__",
        "SELECT l_orderkey, SUM(l_extendedprice * (1 - l_discount)) AS revenue, o_orderdate, o_shippriority FROM customer, orders, lineitem WHERE c_mktsegment = '__CONST__' AND c_custkey = o_custkey AND l_orderkey = o_orderkey AND o_orderdate < DATE '__CONST__' AND l_shipdate > DATE '__CONST__' GROUP BY l_orderkey, o_orderdate, o_shippriority ORDER BY revenue DESC, o_orderdate LIMIT __CONST__",
        "SELECT o_orderpriority, COUNT(*) AS order_count FROM orders WHERE o_orderdate >= DATE '__CONST__' AND o_orderdate < DATE '__CONST__' + INTERVAL '__CONST__' MONTH AND EXISTS (SELECT * FROM lineitem WHERE l_orderkey = o_orderkey AND l_commitdate < l_receiptdate) GROUP BY o_orderpriority ORDER BY o_orderpriority",
        "SELECT n_name, SUM(l_extendedprice * (1 - l_discount)) AS revenue FROM customer, orders, lineitem, supplier, nation, region WHERE c_custkey = o_custkey AND l_orderkey = o_orderkey AND l_suppkey = s_suppkey AND c_nationkey = s_nationkey AND s_nationkey = n_nationkey AND n_regionkey = r_regionkey AND r_name = '__CONST__' AND o_orderdate >= DATE '__CONST__' AND o_orderdate < DATE '__CONST__' + INTERVAL '1' YEAR GROUP BY n_name ORDER BY revenue DESC",
        "SELECT SUM(l_extendedprice * l_discount) AS revenue FROM lineitem WHERE l_shipdate >= DATE '__CONST__' AND l_shipdate < DATE '__CONST__' + INTERVAL '1' YEAR AND l_discount BETWEEN __CONST__ - 0.01 AND __CONST__ + 0.01 AND l_quantity < __CONST__",
        "SELECT supp_nation, cust_nation, l_year, SUM(volume) AS revenue FROM (SELECT n1.n_name AS supp_nation, n2.n_name AS cust_nation, EXTRACT(YEAR FROM l_shipdate) AS l_year, l_extendedprice * (1 - l_discount) AS volume FROM supplier, lineitem, orders, customer, nation n1, nation n2 WHERE s_suppkey = l_suppkey AND o_orderkey = l_orderkey AND c_custkey = o_custkey AND s_nationkey = n1.n_nationkey AND c_nationkey = n2.n_nationkey AND ((n1.n_name = '__CONST__' AND n2.n_name = '__CONST__') OR (n1.n_name = '__CONST__' AND n2.n_name = '__CONST__')) AND l_shipdate BETWEEN DATE '__CONST__' AND DATE '__CONST__') AS shipping GROUP BY supp_nation, cust_nation, l_year ORDER BY supp_nation, cust_nation, l_year",
        "SELECT o_year, SUM(CASE WHEN nation = '__CONST__' THEN volume ELSE 0 END) / SUM(volume) AS mkt_share FROM (SELECT EXTRACT(YEAR FROM o_orderdate) AS o_year, l_extendedprice * (1 - l_discount) AS volume, n2.n_name AS nation FROM part, supplier, lineitem, orders, customer, nation n1, nation n2, region WHERE p_partkey = l_partkey AND s_suppkey = l_suppkey AND l_orderkey = o_orderkey AND o_custkey = c_custkey AND c_nationkey = n1.n_nationkey AND n1.n_regionkey = r_regionkey AND r_name = '__CONST__' AND s_nationkey = n2.n_nationkey AND o_orderdate BETWEEN DATE '__CONST__' AND DATE '__CONST__' AND p_type = '__CONST__') AS all_nations GROUP BY o_year ORDER BY o_year",
        "SELECT nation, o_year, SUM(amount) AS sum_profit FROM (SELECT n_name AS nation, EXTRACT(YEAR FROM o_orderdate) AS o_year, l_extendedprice * (1 - l_discount) - ps_supplycost * l_quantity AS amount FROM part, supplier, lineitem, partsupp, orders, nation WHERE s_suppkey = l_suppkey AND ps_suppkey = l_suppkey AND ps_partkey = l_partkey AND p_partkey = l_partkey AND o_orderkey = l_orderkey AND s_nationkey = n_nationkey AND p_name LIKE '%__CONST__%') AS profit GROUP BY nation, o_year ORDER BY nation, o_year DESC",
        "SELECT c_custkey, c_name, SUM(l_extendedprice * (1 - l_discount)) AS revenue, c_acctbal, n_name, c_address, c_phone, c_comment FROM customer, orders, lineitem, nation WHERE c_custkey = o_custkey AND l_orderkey = o_orderkey AND o_orderdate >= DATE '__CONST__' AND o_orderdate < DATE '__CONST__' + INTERVAL '3' MONTH AND l_returnflag = 'R' AND c_nationkey = n_nationkey GROUP BY c_custkey, c_name, c_acctbal, c_phone, n_name, c_address, c_comment ORDER BY revenue DESC LIMIT __CONST__",
    ]

    sqls = []
    for t in templates:
        sqls.append({"sql": t, "source": "tpch", "label": "benign"})

    save_csv(sqls, out_dir / "tpch_templates.csv")
    print(f"  NOTE: {len(templates)} TPC-H templates saved. Use TPC-H qgen tool to")
    print(f"        generate full 180K with parameter substitution.")
    print(f"        Download: https://www.tpc.org/tpc_documents_current_versions/current_specifications5.asp")


# ---------------------------------------------------------------------------
# 4. TPC-DS queries (99 standard BI/OLAP queries)
# ---------------------------------------------------------------------------

def generate_tpcds_queries(out_dir: Path):
    """Download TPC-DS query templates from public sources."""
    print("\n[4/8] TPC-DS BI/OLAP Workload")

    # TPC-DS templates from databricks/tpcds-kit on GitHub
    url = "https://github.com/databricks/tpcds-kit/archive/refs/heads/master.zip"

    with tempfile.TemporaryDirectory() as tmp:
        zpath = Path(tmp) / "tpcds.zip"
        if not download(url, zpath, "tpcds-kit"):
            print("  MANUAL: Download from https://www.tpc.org/tpcds/")
            return

        sqls = []
        with zipfile.ZipFile(zpath) as zf:
            for name in zf.namelist():
                if "/query_templates/" in name and name.endswith(".tpl"):
                    content = zf.read(name).decode("utf-8", errors="replace")
                    # Extract SQL from template (skip dsqgen directives)
                    lines = []
                    for line in content.split("\n"):
                        stripped = line.strip()
                        if stripped.startswith("define") or stripped.startswith("["):
                            continue
                        lines.append(line)
                    sql = "\n".join(lines).strip()
                    if sql and "select" in sql.lower():
                        sqls.append({
                            "sql": sql.replace("\n", " ").strip(),
                            "source": "tpcds",
                            "label": "benign"
                        })

        sqls = filter_benign(sqls)
        if sqls:
            save_csv(sqls, out_dir / "tpcds_templates.csv")
            print(f"  NOTE: Templates saved. Use dsqgen to generate full 99K with substitution.")
        else:
            print("  No templates extracted; check zip structure")


# ---------------------------------------------------------------------------
# 5. (removed) LogHub: the system-log templates turned out to contain zero
#    SQL statements, so they would only pollute the benign corpus.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 6. Public SQLi datasets (Kaggle/IEEE mirrors)
# ---------------------------------------------------------------------------

def download_sqli_datasets(out_dir: Path):
    """Download publicly available SQLi attack datasets."""
    print("\n[6/8] Public SQLi Attack Datasets")

    # Public SQLi payload lists from PayloadsAllTheThings and fuzzdb
    urls = {
        "patt_auth_bypass": "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/Auth_Bypass.txt",
        "patt_sqli_generic": "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/FUZZ_SQLi_INSERT.txt",
        "patt_sqli_order_by": "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder/SQL-Injection",
        "fuzzdb_generic_blind": "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/attack/sql-injection/detect/GenericBlind.txt",
        "fuzzdb_generic_union": "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/attack/sql-injection/detect/GenericUnion.txt",
        "fuzzdb_mssql": "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/attack/sql-injection/detect/MSSQL.txt",
        "fuzzdb_mysql": "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/attack/sql-injection/detect/MySQL.txt",
        "fuzzdb_oracle": "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/attack/sql-injection/detect/oracle.txt",
        "fuzzdb_postgres": "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/attack/sql-injection/detect/PostgreSQL.txt",
        "fuzzdb_xplatform": "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/attack/sql-injection/detect/xplatform.txt",
    }

    all_sqls = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, url in urls.items():
            fpath = Path(tmp) / f"{name}.txt"
            if download(url, fpath, name):
                content = fpath.read_text(encoding="utf-8", errors="replace")
                for line in content.strip().split("\n"):
                    line = line.strip()
                    if line and not line.startswith("#"):
                        all_sqls.append({
                            "sql": line,
                            "source": "payloadbox",
                            "label": "malicious"
                        })

    # Deduplicate + drop anything that is not SQL or a SQL-injection payload
    seen = set()
    unique = []
    for s in all_sqls:
        if s["sql"] not in seen:
            seen.add(s["sql"])
            unique.append(s)
    unique = filter_malicious(unique)

    if unique:
        save_csv(unique, out_dir / "public_sqli_payloads.csv")

    print("\n  MANUAL datasets (require registration):")
    print("  - IEEE DataPort SQLi: https://ieee-dataport.org/documents/sql-injection-dataset")
    print("  - CIC-SQLi-2018: https://www.unb.ca/cic/datasets/ids-2018.html")


# ---------------------------------------------------------------------------
# 6b. DVWA-style payloads (SecLists + payloadbox)
# ---------------------------------------------------------------------------

def download_dvwa_payloads(out_dir: Path):
    """Download SQLi payloads from SecLists and payloadbox. These are the
    canonical lists testers aim at DVWA-style vulnerable web apps. Sources
    here are distinct from the fuzzdb + PayloadsAllTheThings set pulled in
    download_sqli_datasets()."""
    print("\n[6b/8] DVWA-style SQLi Payloads (SecLists + payloadbox)")

    patt_base = "https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/SQL%20Injection/Intruder"
    seclists_base = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/Databases"
    foospidy_base = "https://raw.githubusercontent.com/foospidy/payloads/master"
    urls = {
        # SecLists SQLi subdirectory (distinct file set from fuzzdb raw)
        "seclists_generic": f"{seclists_base}/SQLi/Generic-SQLi.txt",
        "seclists_generic_blind": f"{seclists_base}/SQLi/Generic-BlindSQLi.fuzzdb.txt",
        "seclists_quick": f"{seclists_base}/SQLi/quick-SQLi.txt",
        "seclists_mysql": f"{seclists_base}/SQLi/MySQL.fuzzdb.txt",
        "seclists_mysql_bypass": f"{seclists_base}/SQLi/MySQL-SQLi-Login-Bypass.fuzzdb.txt",
        "seclists_mssql": f"{seclists_base}/SQLi/MSSQL.fuzzdb.txt",
        "seclists_oracle": f"{seclists_base}/SQLi/Oracle.fuzzdb.txt",
        "seclists_polyglots": f"{seclists_base}/SQLi/SQLi-Polyglots.txt",
        "seclists_auth_bypass": f"{seclists_base}/SQLi/sqli.auth.bypass.txt",
        "seclists_mssql_enum": f"{seclists_base}/MSSQL-Enumeration.fuzzdb.txt",
        "seclists_pg_enum": f"{seclists_base}/Postgres-Enumeration.fuzzdb.txt",
        "seclists_db2_enum": f"{seclists_base}/db2enumeration.fuzzdb.txt",
        "seclists_mysql_lfi": f"{seclists_base}/MySQL-Read-Local-Files.fuzzdb.txt",
        # PayloadsAllTheThings Intruder directory (bulk list files distinct
        # from Auth_Bypass / SQL-Injection pulled by download_sqli_datasets)
        "patt_auth_bypass2": f"{patt_base}/Auth_Bypass2.txt",
        "patt_fuzzdb_mssql_where_time": f"{patt_base}/FUZZDB_MSSQL-WHERE_Time.txt",
        "patt_fuzzdb_mssql": f"{patt_base}/FUZZDB_MSSQL.txt",
        "patt_fuzzdb_mssql_enum": f"{patt_base}/FUZZDB_MSSQL_Enumeration.txt",
        "patt_fuzzdb_mysql": f"{patt_base}/FUZZDB_MYSQL.txt",
        "patt_fuzzdb_mysql_where_time": f"{patt_base}/FUZZDB_MySQL-WHERE_Time.txt",
        "patt_fuzzdb_mysql_lfi": f"{patt_base}/FUZZDB_MySQL_ReadLocalFiles.txt",
        "patt_fuzzdb_oracle": f"{patt_base}/FUZZDB_Oracle.txt",
        "patt_fuzzdb_pg_enum": f"{patt_base}/FUZZDB_Postgres_Enumeration.txt",
        "patt_generic_error": f"{patt_base}/Generic_ErrorBased.txt",
        "patt_generic_fuzz": f"{patt_base}/Generic_Fuzz.txt",
        "patt_generic_time": f"{patt_base}/Generic_TimeBased.txt",
        "patt_generic_union": f"{patt_base}/Generic_UnionSelect.txt",
        "patt_polyglots": f"{patt_base}/SQLi_Polyglots.txt",
        "patt_blind_mssql_insert": f"{patt_base}/payloads-sql-blind-MSSQL-INSERT",
        "patt_blind_mssql_where": f"{patt_base}/payloads-sql-blind-MSSQL-WHERE",
        "patt_blind_mysql_insert": f"{patt_base}/payloads-sql-blind-MySQL-INSERT",
        "patt_blind_mysql_order": f"{patt_base}/payloads-sql-blind-MySQL-ORDER_BY",
        "patt_blind_mysql_where": f"{patt_base}/payloads-sql-blind-MySQL-WHERE",
        # foospidy/payloads SQLi aggregate (including libinjection bypass set)
        "foospidy_libinjection": f"{foospidy_base}/other/sqli/libinjection-bypasses.txt",
        "foospidy_sqlifuzzer": f"{foospidy_base}/other/sqli/sqlifuzzer.txt",
        "foospidy_camoufl4g3": f"{foospidy_base}/other/sqli/camoufl4g3.txt",
        "foospidy_c0rni3sm": f"{foospidy_base}/other/sqli/c0rni3sm.txt",
        "foospidy_d0znpp": f"{foospidy_base}/other/sqli/d0znpp.txt",
        "foospidy_harisec": f"{foospidy_base}/other/sqli/harisec.txt",
        "foospidy_jstnkndy": f"{foospidy_base}/other/sqli/jstnkndy.txt",
        "foospidy_owasp_fcd": f"{foospidy_base}/owasp/fuzzing_code_database/sqli/sqli.txt",
        "foospidy_jbrofuzz": f"{foospidy_base}/owasp/jbrofuzz/sqli.txt",
    }

    all_sqls = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, url in urls.items():
            fpath = Path(tmp) / f"{name}.txt"
            if download(url, fpath, name):
                content = fpath.read_text(encoding="utf-8", errors="replace")
                for line in content.split("\n"):
                    line = line.strip()
                    if line and not line.startswith("#"):
                        all_sqls.append({
                            "sql": line,
                            "source": "dvwa_style",
                            "label": "malicious",
                        })

    seen = set()
    unique = []
    for s in all_sqls:
        if s["sql"] not in seen:
            seen.add(s["sql"])
            unique.append(s)

    unique = filter_malicious(unique)

    if unique:
        save_csv(unique, out_dir / "dvwa_payloads.csv")


# ---------------------------------------------------------------------------
# 7. YCSB workload templates
# ---------------------------------------------------------------------------

def generate_ycsb_templates(out_dir: Path):
    """Generate YCSB-style CRUD query templates."""
    print("\n[7/8] YCSB NoSQL->SQL Workload Templates")

    # YCSB core operations translated to SQL equivalents
    operations = [
        "SELECT * FROM usertable WHERE ycsb_key = '__CONST__'",
        "SELECT field0, field1, field2 FROM usertable WHERE ycsb_key = '__CONST__'",
        "SELECT * FROM usertable WHERE ycsb_key >= '__CONST__' ORDER BY ycsb_key LIMIT __CONST__",
        "UPDATE usertable SET field0 = '__CONST__' WHERE ycsb_key = '__CONST__'",
        "INSERT INTO usertable (ycsb_key, field0, field1, field2, field3, field4, field5, field6, field7, field8, field9) VALUES ('__CONST__', '__CONST__', '__CONST__', '__CONST__', '__CONST__', '__CONST__', '__CONST__', '__CONST__', '__CONST__', '__CONST__', '__CONST__')",
        "DELETE FROM usertable WHERE ycsb_key = '__CONST__'",
        "SELECT * FROM usertable WHERE ycsb_key IN ('__CONST__', '__CONST__', '__CONST__')",
        "SELECT COUNT(*) FROM usertable WHERE field0 = '__CONST__'",
    ]

    sqls = [{"sql": op, "source": "ycsb", "label": "benign"} for op in operations]
    save_csv(sqls, out_dir / "ycsb_templates.csv")
    print("  NOTE: Templates only. Use YCSB (https://github.com/brianfrankcooper/YCSB)")
    print("        to generate full 55K workload traces with value substitution.")


# ---------------------------------------------------------------------------
# 8. SSB (Star Schema Benchmark) queries
# ---------------------------------------------------------------------------

def generate_ssb_queries(out_dir: Path):
    """Generate SSB query templates."""
    print("\n[8/8] SSB (Star Schema Benchmark)")

    templates = [
        # Q1.1 - Q1.3
        "SELECT SUM(lo_extendedprice * lo_discount) AS revenue FROM lineorder, date_ WHERE lo_orderdate = d_datekey AND d_year = __CONST__ AND lo_discount BETWEEN __CONST__ AND __CONST__ AND lo_quantity < __CONST__",
        "SELECT SUM(lo_extendedprice * lo_discount) AS revenue FROM lineorder, date_ WHERE lo_orderdate = d_datekey AND d_yearmonthnum = __CONST__ AND lo_discount BETWEEN __CONST__ AND __CONST__ AND lo_quantity BETWEEN __CONST__ AND __CONST__",
        "SELECT SUM(lo_extendedprice * lo_discount) AS revenue FROM lineorder, date_ WHERE lo_orderdate = d_datekey AND d_weeknuminyear = __CONST__ AND d_year = __CONST__ AND lo_discount BETWEEN __CONST__ AND __CONST__ AND lo_quantity BETWEEN __CONST__ AND __CONST__",
        # Q2.1 - Q2.3
        "SELECT SUM(lo_revenue), d_year, p_brand1 FROM lineorder, date_, part, supplier WHERE lo_orderdate = d_datekey AND lo_partkey = p_partkey AND lo_suppkey = s_suppkey AND p_category = '__CONST__' AND s_region = '__CONST__' GROUP BY d_year, p_brand1 ORDER BY d_year, p_brand1",
        "SELECT SUM(lo_revenue), d_year, p_brand1 FROM lineorder, date_, part, supplier WHERE lo_orderdate = d_datekey AND lo_partkey = p_partkey AND lo_suppkey = s_suppkey AND p_brand1 BETWEEN '__CONST__' AND '__CONST__' AND s_region = '__CONST__' GROUP BY d_year, p_brand1 ORDER BY d_year, p_brand1",
        "SELECT SUM(lo_revenue), d_year, p_brand1 FROM lineorder, date_, part, supplier WHERE lo_orderdate = d_datekey AND lo_partkey = p_partkey AND lo_suppkey = s_suppkey AND p_brand1 = '__CONST__' AND s_region = '__CONST__' GROUP BY d_year, p_brand1 ORDER BY d_year, p_brand1",
        # Q3.1 - Q3.4
        "SELECT c_nation, s_nation, d_year, SUM(lo_revenue) AS revenue FROM customer, lineorder, supplier, date_ WHERE lo_custkey = c_custkey AND lo_suppkey = s_suppkey AND lo_orderdate = d_datekey AND c_region = '__CONST__' AND s_region = '__CONST__' AND d_year >= __CONST__ AND d_year <= __CONST__ GROUP BY c_nation, s_nation, d_year ORDER BY d_year ASC, revenue DESC",
        "SELECT c_city, s_city, d_year, SUM(lo_revenue) AS revenue FROM customer, lineorder, supplier, date_ WHERE lo_custkey = c_custkey AND lo_suppkey = s_suppkey AND lo_orderdate = d_datekey AND c_nation = '__CONST__' AND s_nation = '__CONST__' AND d_year >= __CONST__ AND d_year <= __CONST__ GROUP BY c_city, s_city, d_year ORDER BY d_year ASC, revenue DESC",
        # Q4.1 - Q4.3
        "SELECT d_year, c_nation, SUM(lo_revenue - lo_supplycost) AS profit FROM date_, customer, supplier, part, lineorder WHERE lo_custkey = c_custkey AND lo_suppkey = s_suppkey AND lo_partkey = p_partkey AND lo_orderdate = d_datekey AND c_region = '__CONST__' AND s_region = '__CONST__' AND (p_mfgr = '__CONST__' OR p_mfgr = '__CONST__') GROUP BY d_year, c_nation ORDER BY d_year, c_nation",
        "SELECT d_year, s_nation, p_category, SUM(lo_revenue - lo_supplycost) AS profit FROM date_, customer, supplier, part, lineorder WHERE lo_custkey = c_custkey AND lo_suppkey = s_suppkey AND lo_partkey = p_partkey AND lo_orderdate = d_datekey AND c_region = '__CONST__' AND s_region = '__CONST__' AND (d_year = __CONST__ OR d_year = __CONST__) AND (p_mfgr = '__CONST__' OR p_mfgr = '__CONST__') GROUP BY d_year, s_nation, p_category ORDER BY d_year, s_nation, p_category",
        "SELECT d_year, s_city, p_brand1, SUM(lo_revenue - lo_supplycost) AS profit FROM date_, customer, supplier, part, lineorder WHERE lo_custkey = c_custkey AND lo_suppkey = s_suppkey AND lo_partkey = p_partkey AND lo_orderdate = d_datekey AND c_region = '__CONST__' AND s_nation = '__CONST__' AND (d_year = __CONST__ OR d_year = __CONST__) AND p_category = '__CONST__' GROUP BY d_year, s_city, p_brand1 ORDER BY d_year, s_city, p_brand1",
    ]

    sqls = [{"sql": t, "source": "ssb", "label": "benign"} for t in templates]
    save_csv(sqls, out_dir / "ssb_templates.csv")
    print("  NOTE: 11 SSB templates saved. Generate full 45K with parameter substitution.")


# ---------------------------------------------------------------------------
# CSE-CIC-IDS2018 (optional, large: ~55 GiB per day)
# ---------------------------------------------------------------------------

CIC_BUCKET_PREFIX = (
    "s3://cse-cic-ids2018/Original Network Traffic and Log data"
)

# Only the web-attacks days contain SQL injection traffic. Every other
# day in the bucket is DoS/DDoS/brute-force/infiltration/botnet and
# contributes nothing to a SQLi benchmark.
CIC_SQLI_DAYS = [
    "Thursday-22-02-2018",
    "Friday-23-02-2018",
]


def download_cicids2018(out_dir: Path, days: list[str]):
    """Sync one or more CSE-CIC-IDS2018 day subtrees from the public AWS bucket.

    Auth-free (--no-sign-request), but **large**: each SQLi attack day is
    roughly 55 GiB of raw PCAPs + logs + memory dumps. After downloading,
    extract payloads with `bench/ingest_cicids2018.py` and delete the raw
    tree to reclaim the disk.
    """
    if shutil.which("aws") is None:
        print("  CIC-IDS2018: SKIP (aws CLI not found in PATH)")
        return
    root = out_dir / "cse-cic-ids2018"
    root.mkdir(parents=True, exist_ok=True)
    for day in days:
        if day not in CIC_SQLI_DAYS:
            print(f"  CIC-IDS2018: SKIP {day} (not a SQLi attack day)")
            continue
        dst = root / day
        print(f"  CIC-IDS2018: syncing {day} -> {dst}")
        print(f"    (~55 GiB, pass --no-cic to skip this step)")
        cmd = [
            "aws", "s3", "sync", "--no-sign-request",
            f"{CIC_BUCKET_PREFIX}/{day}",
            str(dst),
        ]
        rc = subprocess.call(cmd)
        if rc != 0:
            print(f"    WARN: aws s3 sync returned {rc} for {day}")
        else:
            print(f"    done: {day}")
    print("  CIC-IDS2018: run `python3 bench/ingest_cicids2018.py` next")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Download datasets for composite corpus")
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR,
                        help="Output directory for downloaded datasets")
    parser.add_argument("--cic", action="store_true",
                        help="Also sync CSE-CIC-IDS2018 SQLi attack days "
                             "from s3://cse-cic-ids2018 (~110 GiB for both days)")
    parser.add_argument("--cic-days", nargs="+", default=CIC_SQLI_DAYS,
                        metavar="DAY",
                        help="Which CIC-IDS2018 day subtrees to sync "
                             "(default: Thu-22-02 + Fri-23-02, the two "
                             "web-attacks days)")
    args = parser.parse_args()

    out_dir = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 60)
    print("Composite Corpus Dataset Downloader")
    print("=" * 60)

    # Auto-downloadable
    download_sqlmap_payloads(out_dir)
    download_csic2010(out_dir)
    download_sqli_datasets(out_dir)
    download_dvwa_payloads(out_dir)

    # Generator-based (templates + instructions)
    generate_tpch_queries(out_dir)
    generate_tpcds_queries(out_dir)
    generate_ssb_queries(out_dir)
    generate_ycsb_templates(out_dir)

    # Optional large PCAP sync (off by default)
    if args.cic:
        download_cicids2018(out_dir, args.cic_days)

    # Summary
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)

    total = 0
    for f in sorted(out_dir.glob("*.csv")):
        with open(f) as fh:
            count = sum(1 for _ in fh) - 1  # minus header
        total += count
        print(f"  {f.name}: {count:,} queries")

    print(f"\n  Total downloaded/generated: {total:,}")

    print("\n  STILL NEEDED (manual, auth-gated):")
    print("  -------------------------------------------------------")
    print("  IEEE DataPort SQLi Detection Dataset (244K, DOI 10.21227/qqtb-1803)")
    print("    URL   : https://ieee-dataport.org/documents/sql-injection-detection-dataset")
    print("    Auth  : IEEE DataPort subscription required")
    print("    Place : bench/data/corpus/SQL_Injection_Detection_Dataset.csv")
    print("    Run   : python3 bench/ingest_ieee_sqli.py")
    print()
    print("  Kaggle SQL Injection Dataset (31K, sajid576)")
    print("    URL   : https://www.kaggle.com/datasets/sajid576/sql-injection-dataset")
    print("    Auth  : free Kaggle account")
    print("    Place : bench/data/corpus/Modified_SQL_Dataset.csv")
    print("    Run   : python3 bench/ingest_ieee_sqli.py \\")
    print("              --input  bench/data/corpus/Modified_SQL_Dataset.csv \\")
    print("              --output bench/data/corpus/kaggle_sqli.csv \\")
    print("              --source kaggle_sajid576")
    print()
    print("  CSE-CIC-IDS2018 (~110 GiB for both SQLi attack days)")
    print("    URL   : https://www.unb.ca/cic/datasets/ids-2018.html")
    print("    Auth  : none (AWS Open Data, --no-sign-request)")
    print("    Run   : python3 bench/download_datasets.py --cic")
    print("    Then  : python3 bench/ingest_cicids2018.py")
    print("  -------------------------------------------------------")
    print("  TPC-H full (180K) ............ run qgen with parameter substitution")
    print("  TPC-DS full (99K) ............ run dsqgen with parameter substitution")
    print("  SSB full (45K) ............... run with parameter substitution")
    print("  YCSB full (55.5K) ............ run YCSB workload generator")


if __name__ == "__main__":
    main()
