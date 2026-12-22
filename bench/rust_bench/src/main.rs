//! Standalone benchmark for the fingerprint-based SQLi detector.
//! Mirrors the canonicalization pipeline from the production Rust sidecar.
//! Usage: cargo run --release -- --benign ../../bench/data/benign.csv --malicious ../../bench/data/malicious.csv

use regex::{Regex, RegexBuilder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::env;
use std::fs::File;
use std::io::BufReader;
use std::time::Instant;

// --- Regex patterns (mirrors src/main.rs) ---

fn single_quoted() -> Regex { Regex::new(r"'([^']|'')*?'").unwrap() }
fn double_quoted() -> Regex { Regex::new(r#""([^"\\]|\\.)*?""#).unwrap() }
fn numeric_const() -> Regex { Regex::new(r"\b\d+(\.\d+)?[smhdMy]?\b").unwrap() }
fn boolean_null() -> Regex {
    RegexBuilder::new(r"\b(true|false|null)\b")
        .case_insensitive(true)
        .build()
        .unwrap()
}
fn timestamp_lit() -> Regex { Regex::new(r"(?i)TIMESTAMP\s*'[^']*'").unwrap() }
fn cast_expr() -> Regex { Regex::new(r"(?i)CAST\s*\([^)]*\)").unwrap() }
fn array_lit() -> Regex { Regex::new(r"(?i)ARRAY\s*\[[^\]]*\]").unwrap() }
fn map_lit() -> Regex { Regex::new(r"(?i)MAP\s*\([^)]*\)").unwrap() }
fn uuid_pat() -> Regex {
    Regex::new(r"(?i)[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}").unwrap()
}

// Finds JSON embedded in SQL as a Quickwit catalog table name:
//   `FROM|JOIN catalog.db.schema.table."{JSON}"`
// Only this shape is real JSON. Trino `raw_query(query => '...')` bodies
// are Lucene / search DSL strings, not JSON, and must NOT be parsed here
// (user clarification, 2026-04-11): routing them through serde_json would
// corrupt benign Lucene queries. The malicious raw_query handcrafted set
// is caught by the outer SQL canonicalization instead.
fn json_envelope() -> Regex {
    Regex::new(
        r#"(?xi)
        (?:FROM|JOIN)\s+
        (?:quickwit|maya_tenant|maya_envanter|maya_grafana)\.
        (?:[A-Za-z_][A-Za-z0-9_]*\.){0,2}[A-Za-z_][A-Za-z0-9_]*
        \."(?P<blob>\{(?:[^"]|"")*?\})"
        "#,
    )
    .unwrap()
}

struct Patterns {
    single_quoted: Regex,
    double_quoted: Regex,
    numeric: Regex,
    boolean_null: Regex,
    timestamp: Regex,
    cast: Regex,
    array: Regex,
    map: Regex,
    uuid: Regex,
    json_env: Regex,
}

impl Patterns {
    fn new() -> Self {
        Self {
            single_quoted: single_quoted(),
            double_quoted: double_quoted(),
            numeric: numeric_const(),
            boolean_null: boolean_null(),
            timestamp: timestamp_lit(),
            cast: cast_expr(),
            array: array_lit(),
            map: map_lit(),
            uuid: uuid_pat(),
            json_env: json_envelope(),
        }
    }
}

// Recursively collapse every leaf JSON value to `"__CONST__"`. Object keys
// and the nesting structure are preserved, so a benign aggregation pipeline
// canonicalizes to a stable shape while any structural deviation (extra
// keys, nested SQL, broken quoting) diverges. This is the minimal bench-side
// analogue of src/main.rs `scrub_json` — we deliberately drop the few
// structural keys the production version pins (`field`, `order`, `missing`,
// `start_timestamp`, `end_timestamp`, `fixed_interval`) because the bench
// corpus does not need that level of stability and flattening is safer for
// malicious inputs.
fn scrub_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), scrub_json_value(v));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(scrub_json_value).collect()),
        _ => Value::String("__CONST__".into()),
    }
}

// Find every JSON envelope in `sql` and rewrite each blob to its scrubbed
// canonical form. Blobs that do not parse as JSON are left as-is: the outer
// SQL canonicalization still runs on them and will flag structural breakage.
fn scrub_sql_json(sql: &str, p: &Patterns) -> String {
    if !sql.contains('{') {
        return sql.to_string();
    }
    let mut out = String::with_capacity(sql.len());
    let mut last = 0usize;
    for caps in p.json_env.captures_iter(sql) {
        let Some(blob) = caps.name("blob") else { continue };
        let start = blob.start();
        let end = blob.end();
        out.push_str(&sql[last..start]);
        // Trino doubles inner `"` to `""` inside catalog-path identifiers;
        // unescape before parsing and re-escape after re-serializing.
        let unescaped = blob.as_str().replace("\"\"", "\"");
        let replaced = match serde_json::from_str::<Value>(&unescaped) {
            Ok(v) => serde_json::to_string(&scrub_json_value(&v))
                .map(|s| s.replace('"', "\"\""))
                .unwrap_or_else(|_| blob.as_str().to_string()),
            Err(_) => blob.as_str().to_string(),
        };
        out.push_str(&replaced);
        last = end;
    }
    out.push_str(&sql[last..]);
    out
}

const CONST: &str = "__CONST__";

fn strip_constants(sql: &str, p: &Patterns) -> String {
    let s = p.timestamp.replace_all(sql, "TIMESTAMP '__CONST__'");
    let s = p.single_quoted.replace_all(&s, "'__CONST__'");
    let s = p.double_quoted.replace_all(&s, "\"__CONST__\"");
    let s = p.numeric.replace_all(&s, CONST);
    let s = p.boolean_null.replace_all(&s, CONST);
    let s = p.array.replace_all(&s, "ARRAY[__CONST__]");
    let s = p.map.replace_all(&s, "MAP(__CONST__)");
    let s = p.cast.replace_all(&s, "CAST(__CONST__)");
    s.into_owned()
}

fn normalize_uuid_and_numbers(s: &str, p: &Patterns) -> String {
    let s = p.uuid.replace_all(s, CONST);
    let s = p.numeric.replace_all(&s, CONST);
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut s = s.replace("__CONST__ __CONST__", CONST);
    while s.contains("__CONST____CONST__") {
        s = s.replace("__CONST____CONST__", CONST);
    }
    s
}

fn canonicalize(sql: &str, p: &Patterns) -> String {
    let s = scrub_sql_json(sql, p);
    let s = strip_constants(&s, p);
    let s = normalize_uuid_and_numbers(&s, p);
    let mut s = s.to_lowercase();
    for ch in &[' ', '\'', '"', ',', '-', '+', '*'] {
        s = s.replace(*ch, "");
    }
    while s.contains("__const____const__") {
        s = s.replace("__const____const__", "__const__");
    }
    s
}

fn fingerprint(sql: &str, p: &Patterns) -> String {
    let canon = canonicalize(sql, p);
    let hash = Sha256::digest(canon.as_bytes());
    format!("{:x}", hash)
}

const MIN_CANONICAL_LEN: usize = 8;

/// Canonicalize once and return either (fingerprint) or None when the
/// canonical form is shorter than MIN_CANONICAL_LEN, meaning the query
/// should be auto-flagged as suspicious without even consulting the
/// allowlist. Compared to calling canonicalize twice this halves the
/// per-query cost on the hot path.
fn classify(sql: &str, p: &Patterns) -> Option<String> {
    let canon = canonicalize(sql, p);
    if canon.len() < MIN_CANONICAL_LEN {
        return None;
    }
    let hash = Sha256::digest(canon.as_bytes());
    Some(format!("{:x}", hash))
}

fn load_csv(path: &str) -> Vec<String> {
    let file = File::open(path).unwrap_or_else(|e| panic!("Cannot open {}: {}", path, e));
    let mut rdr = csv::Reader::from_reader(BufReader::new(file));
    let mut rows = Vec::new();
    for result in rdr.records() {
        let record = result.unwrap();
        if let Some(sql) = record.get(0) {
            let sql = sql.trim();
            if !sql.is_empty() {
                rows.push(sql.to_string());
            }
        }
    }
    rows
}

fn main() {
    let args: Vec<String> = env::args().collect();

    // Support: <exe> <data_dir> OR <exe> --benign <path> --malicious <path>
    let (benign_path, malicious_path) = if args.contains(&"--benign".to_string()) {
        let bi = args.iter().position(|a| a == "--benign").unwrap() + 1;
        let mi = args.iter().position(|a| a == "--malicious").unwrap() + 1;
        (args[bi].clone(), args[mi].clone())
    } else {
        let data_dir = if args.len() > 1 { &args[1] } else { "../data" };
        (format!("{}/benign.csv", data_dir), format!("{}/malicious.csv", data_dir))
    };

    let benign = load_csv(&benign_path);
    let malicious = load_csv(&malicious_path);
    println!("Loaded {} benign + {} malicious = {} total",
             benign.len(), malicious.len(), benign.len() + malicious.len());

    let p = Patterns::new();

    // Training: build allowlist from benign. `classify` returns None for
    // queries whose canonical form is shorter than MIN_CANONICAL_LEN,
    // refusing them enrollment: admitting them would create trivial
    // collisions with attack fragments like `--`, `select`, or the
    // empty string.
    let train_start = Instant::now();
    let allowlist: HashSet<String> = benign.iter()
        .filter_map(|sql| classify(sql, &p))
        .collect();
    let train_elapsed = train_start.elapsed();
    println!("Allowlist: {} fingerprints (built in {:.3}ms)",
             allowlist.len(), train_elapsed.as_secs_f64() * 1000.0);

    // Warm up regex (first call compiles)
    let _ = fingerprint("SELECT 1", &p);

    // Benchmark: detect all queries
    let mut tp = 0u64;
    let mut fp = 0u64;
    let mut tn = 0u64;
    let mut fn_ = 0u64;

    let detect_start = Instant::now();

    for sql in &malicious {
        let flagged = match classify(sql, &p) {
            None => true,
            Some(hash) => !allowlist.contains(&hash),
        };
        if flagged { tp += 1; } else { fn_ += 1; }
    }
    for sql in &benign {
        let flagged = match classify(sql, &p) {
            None => true,
            Some(hash) => !allowlist.contains(&hash),
        };
        if flagged { fp += 1; } else { tn += 1; }
    }

    let detect_elapsed = detect_start.elapsed();
    let total = (tp + fp + tn + fn_) as f64;
    let avg_us = detect_elapsed.as_secs_f64() * 1e6 / total;

    println!("\n=== Results (Rust native) ===");
    println!("TP: {}, FP: {}, TN: {}, FN: {}", tp, fp, tn, fn_);
    println!("TPR:      {:.2}%", tp as f64 / (tp + fn_) as f64 * 100.0);
    println!("FPR:      {:.3}%", fp as f64 / (fp + tn) as f64 * 100.0);
    println!("Accuracy: {:.2}%", (tp + tn) as f64 / total * 100.0);
    println!("Avg latency: {:.1} μs/query", avg_us);
    println!("Total time:  {:.3} s ({} queries)", detect_elapsed.as_secs_f64(), total as u64);
    println!("Throughput:  {:.0} queries/sec", total / detect_elapsed.as_secs_f64());
}
