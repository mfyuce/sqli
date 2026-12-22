use std::time::Instant;
use itertools::Itertools;
// use md5::{Digest, Md5};
use sqlx::{Row};
use anyhow::{Result};
use once_cell::sync::Lazy;
// use rayon::prelude::*;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value};
use sha2::{Digest, Sha256};
use std::{collections::{HashSet}, env};
use tracing::{debug, error, info};
use dashmap::{DashMap, DashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize};
use once_cell::sync::OnceCell;
use sqlx::PgPool;
use crate::pb::maya_jwt_bloom;
use tokio::sync::{mpsc, Semaphore};
use tokio::sync::mpsc::Sender;
use futures::stream::{self, StreamExt};
use std::{fs::OpenOptions, io::Write};


mod pb;

// What flows across the channel
pub struct Work {
    sql_variant: String,
    vars: Value,   // if large, you can make this Arc<Value>
    is_dbg: bool,
}
pub async fn exec_first_string(pool: &PgPool, sql: &str) -> Option<String> {
    // returns first column of first row as String, or None
    sqlx::query_scalar::<_, String>(sql)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
}
fn md5_hex(s: &str) -> String {
    format!("{:x}", md5::compute(s.as_bytes()))
}


#[allow(dead_code)]
struct GrpcClients {
    // client: proto::maya_jwt_bloom::maya_jwt_bloom_client::MayaJwtBloomClient<tonic::transport::Channel>,
}

// ====== CONSTANTS / ENV ======
static MAYA_BLOOM_FILTER_SERVER: Lazy<String> = Lazy::new(|| {
    env::var("MAYA_BLOOM_FILTER_SERVER")
        .expect("MAYA_BLOOM_FILTER_SERVER must be set (host:port of the Bloom filter gRPC service)")
});
const MAYA_BLOOM_FILTER_BUCKET: &str = "grafana_sql_hashes";

/// Set COLLECT_SQL_CSV to a file path to append raw+canonical+fingerprint rows.
/// Leave unset or empty to disable collection.
static COLLECT_SQL_CSV: Lazy<Option<String>> = Lazy::new(|| {
    env::var("COLLECT_SQL_CSV").ok().filter(|s| !s.is_empty())
});

// ====== REGEX ======
static SINGLE_QUOTED_STRING: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"'([^']|'')*?'").unwrap());
static DOUBLE_QUOTED_STRING: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#""([^"\\]|\\.)*?""#).unwrap());
static NUMERIC_CONSTANT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b\d+(\.\d+)?[smhdMy]?\b").unwrap());
static NUMERIC_CONSTANT_WITH_UNIT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(\d+(?:\.\d+)?)([smhdMy]?)\b").unwrap());
static BOOLEAN_NULL: Lazy<Regex> = Lazy::new(|| {
    RegexBuilder::new(r"\b(true|false|null)\b")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static TIMESTAMP_LITERAL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)TIMESTAMP\s*'[^']*'").unwrap());
static CAST_EXPRESSION: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)CAST\s*\(([^)]*)\)").unwrap());
static ARRAY_LITERAL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)ARRAY\s*\[([^]]*)\]").unwrap());
static MAP_LITERAL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)MAP\s*\(([^)]*)\)").unwrap());
static QUICKWIT_JSON: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?xi)
        (?P<kw>FROM|JOIN)\s+
        (?P<root>quickwit|maya_tenant|maya_envanter|maya_grafana)\.
        (?P<name>(?:[A-Za-z_][A-Za-z0-9_]*\.){0,2}[A-Za-z_][A-Za-z0-9_]*)   # db.schema.table or schema.table or table
        \."(?P<blob>(?:[^"]|"")*?)"                                          # quoted JSON blob
        (?P<tail>(?:\s+(?:AS\b|$)|\s*[,)]|\s*$))                              # <- capture, don't look ahead
        "#
    )
        .expect("QUICKWIT_JSON regex must compile")
});
static MULTILINE_QUERIES: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(\"\"query\"\"\s*:\s*\"\")([\s\S]*?)(\"\")"#).unwrap());
static UUID_PATTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}").unwrap());
static GRAFANA_VAR_PATTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#""(.*?)"\s*:\s*\d+|(\$\{[^}]+\}|\$[a-zA-Z_][a-zA-Z0-9_]*)"#).unwrap());


// already had:
static ALL_VIEW_VARIABLES: OnceCell<Arc<Vec<(String, String)>>> = OnceCell::new();
static ALL_LIBRARY_PANELS: OnceCell<Arc<Vec<(String, String, String)>>> = OnceCell::new();

// new: the *names* of global view vars, and the exec cache
static ALL_VIEW_VARIABLES_NAME: OnceCell<Arc<HashSet<String>>> = OnceCell::new();
static EXEC_VIEWS_CACHE: OnceCell<DashMap<String, String>> = OnceCell::new();

// ====== SUPPORT TYPES ======
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardRow {
    pub uid: String,
    pub title: String,
    pub data: String, // raw JSON string
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LibraryPanelRow {
    pub uid: String,
    pub name: String,
    pub model: String, // raw JSON
}
/// ("k","v1") from maya_global_settings
pub type ViewVarKV = (String, String);


// ====== GLOBALS (mirroring Python) ======
// static WORDISH: Lazy<HashSet<char>> = Lazy::new(|| {
//     let mut s = HashSet::new();
//     for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-".chars() {
//         s.insert(c);
//     }
//     s
// });

// cache for cleaned JSON blobs (equiv. to Python json_cache)
static JSON_CACHE: Lazy<dashmap::DashMap<String, String>> = Lazy::new(|| dashmap::DashMap::new());


/// Split top-level Jinja if/elif/else chains into placeholders.
/// Returns the template with [[IF_BLOCK_i]] placeholders and, for each block,
/// a Vec of branch bodies (tags removed).
pub fn find_if_blocks(source: &str, _include_branch_tags: bool) -> (String, Vec<Vec<String>>) {
    // normalize elseif -> elif
    let src = source.replace("{%elseif", "{% elif")
        .replace("{% elseif", "{% elif");

    // scan helper
    let next_tag = |from: usize| -> Option<(usize, usize)> {
        let s = &src[from..];
        let o = s.find("{%")?;
        let s2 = &src[from + o + 2..];
        let c = s2.find("%}")?;
        let start = from + o;
        let end = from + o + 2 + c + 2; // after %】
        Some((start, end))
    };

    #[derive(Clone)]
    struct Chain {
        body_start: usize,     // after the last tag at depth==1
        branches: Vec<String>, // collected branch bodies
        depth: usize,          // nesting depth inside this chain
    }

    let mut cleaned = String::with_capacity(src.len());
    let mut branches_all: Vec<Vec<String>> = Vec::new();

    let mut cursor = 0usize;    // last copied position in src
    let mut i = 0usize;         // scanning cursor
    let mut chain: Option<Chain> = None;

    while let Some((start, end)) = next_tag(i) {
        let tag = src[start + 2 .. end - 2].trim();
        let is_if    = tag.starts_with("if ");
        let is_elif  = tag.starts_with("elif ");
        let is_else  = tag == "else" || tag.starts_with("else ");
        let is_endif = tag.starts_with("endif");

        // handle nesting while inside a chain
        if let Some(ch) = chain.as_mut() {
            if is_if {
                ch.depth += 1;
                i = end;
                continue;
            }
            if is_endif && ch.depth > 1 {
                ch.depth -= 1;
                i = end;
                continue;
            }
        }

        match (&mut chain, is_if, is_elif, is_else, is_endif) {
            // start a new chain
            (None, true, _, _, _) => {
                // copy text before the chain (we DON'T copy the `{% if %}` itself)
                cleaned.push_str(&src[cursor..start]);
                chain = Some(Chain {
                    body_start: end, // body starts after the if-tag
                    branches: Vec::new(),
                    depth: 1,
                });
                i = end;
                cursor = end; // we've consumed up to end of tag
            }

            // elif at top depth: close previous body, start next
            (Some(ch), _, true, _, _) if ch.depth == 1 => {
                let body = &src[ch.body_start..start];
                ch.branches.push(body.to_string());
                ch.body_start = end;
                i = end;
            }

            // else at top depth: close previous body, start else body
            (Some(ch), _, _, true, _) if ch.depth == 1 => {
                let body = &src[ch.body_start..start];
                ch.branches.push(body.to_string());
                ch.body_start = end;
                i = end;
            }

            // endif at top depth: close last body and emit placeholder
            (Some(ch), _, _, _, true) if ch.depth == 1 => {
                let body = &src[ch.body_start..start];
                ch.branches.push(body.to_string());

                let ph = format!("[[IF_BLOCK_{}]]", branches_all.len());
                cleaned.push_str(&ph);

                branches_all.push(std::mem::take(&mut ch.branches));
                chain = None;
                i = end;
                cursor = end;
            }

            // other tag and no active chain → copy it through
            (None, _, _, _, _) => {
                // copy text up to start and the tag itself
                cleaned.push_str(&src[cursor..end]);
                cursor = end;
                i = end;
            }

            // other tag inside a chain at depth>1 → just advance
            _ => {
                i = end;
            }
        }
    }

    // If a chain was left open (unterminated), just copy back the original tail (don’t drop text)
    if chain.is_some() {
        // fall back to original text from the point we started consuming
        // i.e., append from `cursor` (which is after the `{% if %}`) so we don't lose content
        cleaned.push_str(&src[cursor..]);
    } else {
        cleaned.push_str(&src[cursor..]);
    }

    (cleaned, branches_all)
}

/// Expand all combinations by replacing placeholders with branch bodies.
/// Expand all combinations by replacing placeholders with branch bodies.
/// For a single-branch IF (no else), we implicitly add a "" (no render) option.
/// For IF-ELSE, pass two bodies and it will expand both.
pub fn generate_all_variants_multibranch(cleaned: &str, reps: &[Vec<String>]) -> Vec<String> {
    if reps.is_empty() {
        return vec![cleaned.to_string()];
    }

    let mut out = vec![cleaned.to_string()];

    for (i, alts) in reps.iter().enumerate() {
        let ph = format!("[[IF_BLOCK_{i}]]");

        // If there's only one alternative, add an empty "" for the "no render" case.
        let options: Vec<&str> = if alts.len() == 1 {
            vec![alts[0].as_str(), ""] //if only `if`, then a no render option must be there
        } else {
            alts.iter().map(|s| s.as_str()).collect()
        };

        let mut next = Vec::with_capacity(out.len() * options.len());
        for base in out.drain(..) {
            for body in &options {
                next.push(base.replace(&ph, body));
            }
        }
        out = next;
    }

    out
}


// fn reconstruct_multibranch(mut cleaned: String, replacements: &[(String, Vec<String>)], choices: &[usize]) -> String {
//     for (i, choice) in choices.iter().enumerate() {
//         if let Some((ph, branches)) = replacements.get(i) {
//             if let Some(seg) = branches.get(*choice) {
//                 cleaned = cleaned.replace(ph, seg);
//             }
//         }
//     }
//     cleaned
// }

fn collect_column_combinations(variables: &Value, var_name: &str) -> (Option<usize>, Vec<String>) {
    if let Some(arr) = variables.as_array() {
        for (i, v) in arr.iter().enumerate() {
            if v.get("name").and_then(|x| x.as_str()) == Some(var_name) {
                let options: Vec<String> = v.get("options")
                    .and_then(|o| o.as_array())
                    .map(|oa| {
                        oa.iter()
                            .filter_map(|o| o.get("value").and_then(|x| x.as_str()))
                            .filter(|&s| s != "$__all")
                            .map(|s| s.to_string())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();

                let is_multi: bool = v.get("multi")
                    .and_then(|o| o.as_bool())
                    .unwrap_or_default();
                let mut combs: Vec<String> = vec![];
                if is_multi {
                    for r in 1..=options.len() {
                        for c in options.iter().cloned().combinations(r) {
                            combs.push(c.join(","));
                        }
                    }
                }else{
                    for c in options.iter() {
                        combs.push(c.clone());
                    }
                }
                return (Some(i), combs);
            }
        }
    }
    (None, vec!["".to_string()].into_iter().collect())
}
async fn process_item( //<E, Fut>
                       name: &str,
                       blob: &str,
                       // mut emit: E,
                       parent_dash: Option<&Value>,
                       force_debug: bool,
                       pool: &PgPool,
                       tx: &Sender<Work>,
)
// where
//     E: FnMut(&str, &Value, bool) -> Fut,
//     Fut: std::future::Future<Output = ()>,
{
    let js: Value = match serde_json::from_str(blob) {
        Ok(v) => v,
        Err(e) => {
            error!("[{name}] invalid JSON: {e}");
            return;
        }
    };

    let variables = parent_dash
        .and_then(|p| p.get("templating").and_then(|t| t.get("list")).cloned())
        .unwrap_or_else(|| js.get("templating").and_then(|t| t.get("list")).cloned().unwrap_or(Value::Array(vec![])));

    let mut raw_sqls = extract_rawsqls_from_json(&js, ALL_LIBRARY_PANELS.get().map(|v| v.as_ref()).unwrap_or(&vec![]));

    // additional SQL
    raw_sqls.insert(
        "select quote_ident(column_name) as \"column\", data_type as \"type\" \
         from information_schema.columns where quote_ident(table_name) = 'site';"
            .to_string(),
    );

    // variable-sourced queries
    raw_sqls.extend(extract_variable_queries(&variables));
    if let Some(arr) = variables.as_array() {
        for (_, v) in arr.iter().enumerate() {
            let var_name = v.get("name").and_then(|x| x.as_str()).unwrap_or("NoneColumn");
            let (col_idx_opt, col_combs) = collect_column_combinations(&variables,var_name);

            for sql_invariant in raw_sqls.clone() {
                let is_dbg = sql_invariant.to_lowercase().contains("--debug--") || sql_invariant.to_lowercase().contains("--DEBUG--");

                let should_add = if force_debug { is_dbg } else { true };
                if should_add {

                    // pre-apply global/view_* only (also_vars=false)
                    let pre = replace_views_ex(&sql_invariant, &variables, false, false, &pool).await;

                    // split multi-branch
                    let (cleaned, reps) = find_if_blocks(&pre, /*include_branch_tags*/ false);

                    for variant in generate_all_variants_multibranch(&cleaned, &reps).into_iter().collect::<Vec<_>>() {
                        let norm = replace_comments(&variant);

                        let has_columns = norm.contains(format!("${{{}" , var_name).as_str());
                        let iter = if has_columns { col_combs.iter().map(|s| s.as_str()).collect::<Vec<_>>() } else { vec![""] };
                        for r in iter {
                            // clone variables if columns changed
                            let mut cur_vars = variables.clone();
                            if let (Some(ci), true) = (col_idx_opt, !r.is_empty()) {
                                if let Some(arr) = cur_vars.as_array_mut() {
                                    if let Some(v) = arr.get_mut(ci) {
                                        if let Some(cur) = v.get_mut("current") {
                                            if cur.is_object() {
                                                cur.as_object_mut().unwrap().insert("value".into(), Value::String(r.to_string()));
                                            }
                                        }
                                    }
                                }
                            }

                            // emit(&norm, &cur_vars, is_dbg).await;
                            // works.push((norm.clone(), cur_vars, is_dbg));
                            // if the channel is full, this await backpressures instead of allocating more
                            if let Err(e) = tx.send(Work { sql_variant: norm.clone(), vars: cur_vars, is_dbg }).await {
                                error!("channel closed while sending work: {e}");
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

// ====== HELPERS ======
fn collapse_multiline_queries(text: &str) -> String {
    MULTILINE_QUERIES
        .replace_all(text, |caps: &regex::Captures| {
            let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            let inner_clean = Regex::new(r"\s+").unwrap().replace_all(inner, " ").trim().to_string();
            format!("{}{}{}", &caps[1], inner_clean, &caps[3])
        })
        .into_owned()
}
//
// fn sanitize_json_inner_quotes(text: &str) -> String {
//     // faithful port of the Python state machine
//     let mut out = String::with_capacity(text.len());
//     let bytes = text.as_bytes();
//     let n = bytes.len();
//     let mut i = 0usize;
//     let mut in_str = false;
//     let mut escaped = false;
//     let mut pos_in_str: usize = 0;
//     let mut last_char_in_str: Option<char> = None;
//
//     while i < n {
//         let ch = bytes[i] as char;
//
//         if !in_str {
//             out.push(ch);
//             if ch == '"' {
//                 in_str = true;
//                 pos_in_str = 0;
//                 last_char_in_str = None;
//             }
//             i += 1;
//             continue;
//         }
//
//         // in_str == true
//         if escaped {
//             out.push(ch);
//             escaped = false;
//             pos_in_str += 1;
//             last_char_in_str = Some(ch);
//             i += 1;
//             continue;
//         }
//
//         if ch == '\\' {
//             out.push(ch);
//             escaped = true;
//             i += 1;
//             continue;
//         }
//
//         if ch == '"' {
//             // lookahead
//             let nxt = if i + 1 < n { Some(bytes[i + 1] as char) } else { None };
//             // Case A: ""WORD at string start => drop this quote
//             if pos_in_str == 0 {
//                 if let Some(nc) = nxt {
//                     if WORDISH.contains(&nc) || nc == '_' {
//                         i += 1;
//                         continue;
//                     }
//                 }
//             }
//             // Case B: word-ish on left and right => drop
//             if let Some(prev) = last_char_in_str {
//                 if  WORDISH.contains(&prev) || prev == '.'  {
//                     if let Some(nc) = nxt {
//                         if WORDISH.contains(&nc) {
//                             i += 1;
//                             continue;
//                         }
//                         // Case C: token"" => drop first keep second
//                         if nc == '"' {
//                             i += 1;
//                             continue;
//                         }
//                     }
//                 }
//             }
//             // treat as closing
//             out.push('"');
//             in_str = false;
//             i += 1;
//             continue;
//         }
//
//         out.push(ch);
//         pos_in_str += 1;
//         last_char_in_str = Some(ch);
//         i += 1;
//     }
//
//     out
// }

fn normalize_grafana_variables_for_last(input: &str) -> String {
    let replaced = GRAFANA_VAR_PATTERN
        .replace_all(input, |caps: &regex::Captures| {
            if let Some(m) = caps.get(1) {
                let key = m.as_str();
                format!(r#""{}": "__CONST__""#, key)
            } else if caps.get(2).is_some() {
                r#""__CONST__""#.to_string()
            } else {
                caps.get(0).unwrap().as_str().to_string()
            }
        })
        .into_owned();

    // Clean :IN[ ... ] to :IN[__CONST__]
    let res = Regex::new(r":IN\s*\[").unwrap().replace_all(&replaced, ":IN[").into_owned();
    Regex::new(r":IN\[[^\]]*\]").unwrap().replace_all(&res, ":IN[__CONST__]").into_owned()
}

/// Isolate inline comments onto their own lines, then strip comment-only lines.
/// Handles: block comments /* ... */, single-line -- (SQL), // (internal),
/// and MySQL-style # comments.  String literals ('...' and "...") are skipped.
fn replace_comments(sql: &str) -> String {
    // Phase 1: isolate comments onto separate lines
    let isolated = isolate_comments(sql);
    // Phase 2: strip lines that start with a comment marker
    isolated.lines()
        .filter(|l| {
            let t = l.trim_start();
            !(t.starts_with("//") || t.starts_with("--") || t.starts_with('#'))
        })
        .join("\n")
}

/// Replace block comments with \n and insert \n before mid-line single-line
/// comments (-- , //, #), skipping anything inside string literals.
fn isolate_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    while i < len {
        let ch = bytes[i] as char;
        // skip single-quoted strings
        if ch == '\'' {
            out.push(ch);
            i += 1;
            while i < len {
                if bytes[i] == b'\'' {
                    out.push('\'');
                    i += 1;
                    if i < len && bytes[i] == b'\'' {
                        // escaped '' inside string
                        out.push('\'');
                        i += 1;
                    } else {
                        break;
                    }
                } else {
                    out.push(bytes[i] as char);
                    i += 1;
                }
            }
        }
        // skip double-quoted identifiers
        else if ch == '"' {
            out.push(ch);
            i += 1;
            while i < len && bytes[i] != b'"' {
                out.push(bytes[i] as char);
                i += 1;
            }
            if i < len { out.push('"'); i += 1; }
        }
        // block comment /* ... */
        else if ch == '/' && i + 1 < len && bytes[i + 1] == b'*' {
            out.push('\n');
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < len { i += 2; } // skip */
            out.push('\n');
        }
        // single-line comment -- (must not be inside a word, e.g. allow after space/start)
        else if ch == '-' && i + 1 < len && bytes[i + 1] == b'-' {
            out.push('\n');
            // push the rest of the line as-is (will be stripped in phase 2)
            while i < len && bytes[i] != b'\n' {
                out.push(bytes[i] as char);
                i += 1;
            }
        }
        // MySQL # comment
        else if ch == '#' {
            out.push('\n');
            while i < len && bytes[i] != b'\n' {
                out.push(bytes[i] as char);
                i += 1;
            }
        }
        else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

static RE_TS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#""(start_timestamp|end_timestamp)"\s*:\s*(?:[^,\n\r{}()]|\([^)]*\)|\{[^}]*\})+"#)
        .expect("compile timestamp regex")
});
static RE_TS_DBL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"""(start_timestamp|end_timestamp)""\s*:\s*(?:[^,\n\r{}()]|\([^)]*\)|\{[^}]*\})+"#)
        .expect("compile timestamp regex dbl")
});

pub fn replace_timestamp_block(text: &str) -> String {
    // First handle the regular quoted case
    let tmp = RE_TS.replace_all(text, r#""$1": "__CONST__""#);

    // Then handle SQL-escaped double-quoted case
    RE_TS_DBL
        .replace_all(&tmp, r#"""$1"": ""__CONST__"""#)
        .into_owned()
}

// pub fn replace_timestamp_block(text: &str) -> String {
//     // Matches:
//     //   "start_timestamp": ${...}
//     //   "end_timestamp":   123456
//     //   "start_timestamp": "2024-01-01T00:00:00Z"
//     //   "end_timestamp":   true/null/false
//     // and replaces the value with "__CONST__"
//     let re = Regex::new(
//         r#""(start_timestamp|end_timestamp)"\s*:\s*(?:\$\{[^}]+\}|"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)"#
//     ).unwrap();
//
//     let text1 = re.replace_all(text, r#""$1": "__CONST__""#).into_owned();
//
//     let re1 = Regex::new(
//         r#"""(start_timestamp|end_timestamp)""\s*:\s*(?:\$\{[^}]+\}|"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)"#
//     ).unwrap();
//
//     re1.replace_all(&*text1, r#"""$1"": ""__CONST__"""#).into_owned()
// }


fn replace_all_doublespaces(mut s: String) -> String {
    loop {
        let n = s.replace("  ", " ");
        if n == s {
            break;
        }
        s = n;
    }
    s
}

// fn is_structured_json(s: &str) -> bool {
//     let t = s.replace("[\"__CONST__\"]", "[__CONST__]");
//     serde_json::from_str::<Value>(&t).map(|v| v.is_object() || v.is_array()).unwrap_or(false)
// }

fn normalize_sql(s: &str) -> String {
    s.split_whitespace().join(" ")
}

fn normalize_uuid_and_numbers(mut s: String) -> String {
    s = UUID_PATTERN.replace_all(&s, "__CONST__").into_owned();
    s = NUMERIC_CONSTANT.replace_all(&s, "__CONST__").into_owned();
    s = Regex::new(r"\s+").unwrap().replace_all(&s, " ").trim().to_string();
    s = Regex::new(r"__CONST__\s+__CONST__").unwrap().replace_all(&s, "__CONST__").into_owned();
    Regex::new(r"__CONST____CONST__").unwrap().replace_all(&s, "__CONST__").into_owned()
}

fn replace_space(mut norm: String) -> String {
    norm = norm.replace(' ', "");
    norm = norm.replace(r#"""""#, r#"""#);
    norm.trim().to_string()
}

// --- Agg-aware scrub_json key classification ---
// Tier 1: Structural keys -- preserve value as-is (part of the query skeleton)
const STRUCTURAL_KEYS: &[&str] = &[
    "field", "order", "missing", "start_timestamp", "end_timestamp",
    // Aggregation type keys
    "aggs", "aggregations", "terms", "avg", "sum", "min", "max",
    "cardinality", "histogram", "date_histogram", "filters", "range",
    "composite", "nested", "reverse_nested", "significant_terms",
    "percentiles", "stats", "extended_stats", "value_count", "top_hits",
    "filter", "global", "sampler", "adjacency_matrix",
    // Bool / query structure
    "bool", "must", "must_not", "should", "match", "match_phrase",
    "term", "exists", "prefix", "wildcard", "regexp", "fuzzy",
    "and", "or", "not", "in",
    // Meta
    "type", "sort", "_source", "query", "agg_type",
];

// Tier 2: Parameter keys -- strip value to __CONST__
const PARAMETER_KEYS: &[&str] = &[
    "size", "interval", "fixed_interval", "calendar_interval",
    "min_doc_count", "shard_size", "missing_bucket", "offset",
    "format", "time_zone", "include", "exclude",
    "precision_threshold", "sigma", "percents", "keyed",
    "number_of_significant_value_digits", "from", "to",
    "mask", "background_filter",
];

// Tier 3: Dangerous keys -- flag for inspection
const DANGEROUS_KEYS: &[&str] = &[
    "script", "inline", "painless", "params",
];

fn is_structural_key(k: &str) -> bool {
    STRUCTURAL_KEYS.contains(&k)
}
fn is_parameter_key(k: &str) -> bool {
    PARAMETER_KEYS.contains(&k)
}
fn is_dangerous_key(k: &str) -> bool {
    DANGEROUS_KEYS.contains(&k)
}

// scrub_json: recursively normalize JSON values with agg-aware key classification
fn scrub_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                // Special handling for "query" key with string value (embedded SQL/DSL)
                if k == "query" {
                    if let Value::String(s) = v {
                        let mut norm = s.clone();
                        norm = NUMERIC_CONSTANT.replace_all(&norm, "__CONST__").into_owned();
                        norm = BOOLEAN_NULL.replace_all(&norm, "__CONST__").into_owned();
                        norm = ARRAY_LITERAL.replace_all(&norm, "ARRAY[__CONST__]").into_owned();
                        norm = norm.replace(":* ",":__CONST__* ");
                        out.insert(k.clone(), Value::String(normalize_uuid_and_numbers(norm)));
                        continue;
                    }
                    // "query" with object value = structural (bool query etc.)
                    out.insert(k.clone(), scrub_json(v));
                    continue;
                }
                if is_structural_key(k) {
                    // Structural: object/array -> recurse, leaf -> preserve
                    match v {
                        Value::Object(_) | Value::Array(_) => {
                            out.insert(k.clone(), scrub_json(v));
                        }
                        _ => {
                            out.insert(k.clone(), v.clone());
                        }
                    }
                } else if is_parameter_key(k) {
                    // Strip to __CONST__
                    out.insert(k.clone(), "__CONST__".into());
                } else if is_dangerous_key(k) {
                    // Flag: preserve key, mark value as dangerous
                    out.insert(k.clone(), Value::String("__DANGEROUS__".into()));
                } else {
                    // Default: recurse
                    out.insert(k.clone(), scrub_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(scrub_json).collect()),
        Value::String(s) => {
            let repl = NUMERIC_CONSTANT_WITH_UNIT
                .replace_all(s, |caps: &regex::Captures| {
                    format!("__CONST__{}", &caps[2])
                })
                .into_owned();
            Value::String(repl)
        }
        Value::Number(_) | Value::Bool(_) | Value::Null => Value::String("__CONST__".into()),
    }
}
pub fn quote_unquoted_consts(json: &str) -> String {
    // Match:  "size": __CONST__,  or any key followed by unquoted __CONST__
    // Avoids matching when __CONST__ is already in quotes.
    let re = Regex::new(r#""([A-Za-z0-9_]+)"\s*:\s*__CONST__(\b|,|\s*[\]}])"#).unwrap();

    re.replace_all(json, r#""$1": "__CONST__"$2"#).into_owned()
}

async fn protect_qw_json(
    sql: &str,
    variables: &Value,
    pool: &PgPool,
) -> (String, Vec<String>) {
    let mut placeholders: Vec<String> = vec![];

    let sql_norm = {
        let mut s = collapse_multiline_queries(sql);
        s = replace_all_doublespaces(s)
            .replace("both '\"\"", "both '__CONST__")
            .replace("both '\"", "both '__CONST__");
        s
    };

    // Manuel rebuild: captures_iter + push_str
    let mut out = String::with_capacity(sql_norm.len());
    let mut last = 0usize;

    for caps in QUICKWIT_JSON.captures_iter(&sql_norm) {
        let m = caps.get(0).unwrap();
        let kw   = caps.name("kw").map(|m| m.as_str()).unwrap_or("");
        let root = caps.name("root").map(|m| m.as_str()).unwrap_or("");
        let name = caps.name("name").map(|m| m.as_str()).unwrap_or("");
        let blob = caps.name("blob").map(|m| m.as_str()).unwrap_or("");
        let tail = caps.name("tail").map(|m| m.as_str()).unwrap_or("");

        // önceki parçayı ekle
        out.push_str(&sql_norm[last..m.start()]);

        // blob'u işle
        let repl_blob = if blob.is_empty() {
            blob.to_string()
        } else {
            // cache key
            let key = format!("{:x}", md5::compute(blob));
            if let Some(found) = JSON_CACHE.get(&key) {
                found.value().clone()
            } else {
                // JSON dene; değilse SELECT/WITH kontrolü
                let c2 = match serde_json::from_str::<Value>(&*quote_unquoted_consts(&*blob.replace("\"\"", "\""))) {
                    Ok(v) => {
                        serde_json::to_string(&scrub_json(&v)).unwrap_or_else(|_| blob.to_string())
                    },
                    Err(_) => {
                        let low = blob.trim().to_lowercase();
                        if !(low.starts_with("select") || low.starts_with("with")) {
                            // SQL değil -> aynen bırak (ama normalize edelim)
                            replace_space(blob.parse().unwrap())
                        } else {
                            // SQL -> önce view değişkenlerini uygula, sonra sabitleri soy
                            let replaced = replace_views_ex(blob, variables, true, true, pool).await;
                            let stripped = Box::pin(strip_constants_fast(&replaced, variables, pool)).await;
                            replace_space(stripped)
                        }
                    }
                };
                JSON_CACHE.insert(key.clone(), c2.clone());
                c2
            }
        };

        // placeholder id'si
        let id = placeholders.len();
        placeholders.push(repl_blob);

        // yeni parça: ... ."__QW_JSON_{id}__"{tail}
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"{kw} {root}.{name}.__QW_JSON_{id}__{tail}"#
        );

        last = m.end();
    }

    // kalan kuyruk
    out.push_str(&sql_norm[last..]);

    // küçük normalize düzeltmesi
    let protected = out;

    (protected, placeholders)
}

fn unprotect_qw_json(mut sql: String, placeholders: &[String]) -> String {
    for (i, val) in placeholders.iter().enumerate() {
        let normalized = val;
        sql = sql.replace(&format!("__QW_JSON_{}__", i), &format!(r#""{}""#, normalized));
    }
    sql.replace(r#"["__CONST__"]"#, "[__CONST__]")
}

// ====== strip_constants_fast ======
async fn strip_constants_fast(sql: &str,
                              variables: &Value,
                              pool: &PgPool) -> String {
    let (mut s, placeholders) = protect_qw_json(sql, variables, pool).await;

    s = TIMESTAMP_LITERAL.replace_all(&s, "TIMESTAMP '__CONST__'").into_owned();
    s = SINGLE_QUOTED_STRING.replace_all(&s, "'__CONST__'").into_owned();
    s = DOUBLE_QUOTED_STRING.replace_all(&s, r#""__CONST__""#).into_owned();
    s = NUMERIC_CONSTANT.replace_all(&s, "__CONST__").into_owned();
    s = BOOLEAN_NULL.replace_all(&s, "__CONST__").into_owned();
    s = ARRAY_LITERAL.replace_all(&s, "ARRAY[__CONST__]").into_owned();
    s = MAP_LITERAL.replace_all(&s, "MAP(__CONST__)").into_owned();
    s = CAST_EXPRESSION.replace_all(&s, "CAST(__CONST__)").into_owned();

    normalize_sql(&unprotect_qw_json(s, &placeholders))
}

// ====== variables + views ======

async fn apply_var(
    sql: &str, name: &str,
    value: Option<&str>,
    _go_recursively: bool,   // artık kullanılmıyor; isimde '_' bırak
    _pool: &PgPool
) -> String {
    let p_csv  = format!("${{{}:csv}}",  name);
    let p_text = format!("${{{}:text}}", name);
    let p_pipe = format!("${{{}:pipe}}", name);
    let p_regex = format!("${{{}:regex}}", name);
    let p_no_notation = format!("${{{}}}", name);
    let v = value.unwrap_or("__CONST__");

    if sql.contains(&p_csv)
        || sql.contains(&p_text)
        || sql.contains(&p_pipe)
        || sql.contains(&p_regex)
        || sql.contains(&p_no_notation){
        // SADECE tek adım: kesinlikle replace_views_ex çağırma
        return sql.replace(&p_csv, v)
            .replace(&p_text, v)
            .replace(&p_pipe, v)
            .replace(&p_regex, v)
            .replace(&p_no_notation, v);
    }
    sql.to_string()
}
// fn iter_view_or_var_bindings<'a>(
//     variables: &'a Value,
// ) -> Vec<(&'a str, &'a str)> {
//     let mut out = Vec::new();
//
//     // 1️⃣  Grafana 'templating.list' biçimi
//     if let Some(list) = variables.get("templating").and_then(|t| t.get("list")) {
//         if let Some(arr) = list.as_array() {
//             for item in arr {
//                 if let (Some(name), Some(value)) = (
//                     item.get("name").and_then(|n| n.as_str()),
//                     item.get("current")
//                         .and_then(|c| c.get("text"))
//                         .or_else(|| item.get("current").and_then(|c| c.get("value")))
//                         .and_then(|v| v.as_str()),
//                 ) {
//                     out.push((name, value));
//                 }
//             }
//         }
//     }
//
//     // 2️⃣  'variables' düz nesne biçimindeyse (Value::Object)
//     if let Some(map) = variables.as_object() {
//         for (k, v) in map {
//             if let Some(s) = v.as_str() {
//                 out.push((k.as_str(), s));
//             }
//         }
//     }
//
//     // 3️⃣  Eğer 'view_globals' gibi özel alt nesne varsa
//     if let Some(vg) = variables.get("view_globals").and_then(|v| v.as_object()) {
//         for (k, v) in vg {
//             if let Some(s) = v.as_str() {
//                 out.push((k.as_str(), s));
//             }
//         }
//     }
//
//     out
// }

/// Rust equivalent of Python:
/// replace_views(sql, variables, also_vars=True, also_comments=True)
///
/// - `exec_fn` runs SQL when a dynamic `view*` variable must be resolved.
///   It must return the first string value (Python takes `[0]`).
pub async fn replace_views_ex(
    sql: &str,
    variables: &Value,
    also_vars: bool,
    also_comments: bool,
    pool: &PgPool
) -> String {
    let mut out = sql.to_string();

    // 0) quick check - if there's no `${` at all, we can skip everything but comments
    let has_any_placeholder = out.contains("${");
    if !has_any_placeholder {
        return if also_comments { replace_comments(&out) } else { out };
    }
    // Build a fast lookup set of variable names coming from the dashboard JSON
    let user_var_names: std::collections::HashSet<String> = variables
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.get("name").and_then(|x| x.as_str()))
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();

    // 1) global ALL_VIEW_VARIABLES pass
    if let Some(vs) = ALL_VIEW_VARIABLES.get() {
        for (k, v1) in vs.iter() {
            // do NOT replace here if a variable named `k` exists in `variables`
            if user_var_names.contains(k.as_str()) {
                continue;
            }
            if out.contains(&format!("${{{}:text}}", k)) //no  regex and pipe and csv
            {
                out = apply_var(&out, k, Some(v1), /*go_recursively*/ false, pool).await;
            }
        }
    }

    // 2) explicit view variables from dashboard templating
    if let Some(arr) = variables.as_array() {
        // let empty = HashSet::new();
        // build name set of global view vars for quick membership test
        // let view_globals = ALL_VIEW_VARIABLES_NAME
        //     .get()
        //     .map(|a| a.as_ref())
        //     .unwrap_or(&empty);

        for v in arr {
            let Some(name) = v.get("name").and_then(|x| x.as_str()) else { continue; };
            // Only proceed if the SQL contains a placeholder with this name at all
            if !out.contains(&format!("${{{}", name)) {
                continue;
            }

            // Case A: name starts with "view" (no underscore) AND not in global list -> execute its query
            if name.starts_with("view")  {
                if let Some(view_query_to_execute) = v.get("query").and_then(|q| q.as_str()) {

                    // if name == "view_interface_with_site_filter" {
                    //     info!("")
                    // }
                    // recursively replace inside the query itself
                    let cur_replaced = Box::pin(replace_views_ex(view_query_to_execute,
                                                                 variables,
                                                                 true,
                                                                 true,pool)).await;
                    let key = md5_hex(&cur_replaced);

                    // cache get/insert
                    let cache = EXEC_VIEWS_CACHE.get().expect("EXEC_VIEWS_CACHE init");
                    let value_tmp = if let Some(found) = cache.get(&key) {
                        Some(found.value().clone())
                    } else {
                        let res = exec_first_string(&pool, &cur_replaced).await;
                        if let Some(ref val) = res {
                            cache.insert(key, val.parse().unwrap());
                        }
                        res
                    };

                    if let Some(value) = value_tmp {
                        out = apply_var(&out, name, Some(&value), /*go_recursively*/ false, &pool).await;
                    }
                }
                continue;
            }

            // Case B: name starts with "view_" and placeholders exist -> use current.value → query → query.query
            if name.starts_with("view_")
                && (out.contains(&format!("${{{}:csv}}",  name))
                || out.contains(&format!("${{{}:text}}", name))
                || out.contains(&format!("${{{}:pipe}}", name))
                || out.contains(&format!("${{{}:regex}}", name)))
            {
                let mut value: Option<String> = v
                    .get("current").and_then(|c| c.get("value")).and_then(|x| x.as_str().map(|s| s.to_string()));

                if value.is_none() {
                    // fallback to query string or query.query
                    value = v.get("query")
                        .and_then(|q| q.as_str().map(|s| s.to_string())
                            .or_else(|| q.get("query").and_then(|x| x.as_str()).map(|s| s.to_string())));
                }

                if let Some(val) = value {
                    out = apply_var(&out, name, Some(&val), /*go_recursively*/ false, &pool).await;
                }
            }
        }
    }

    // 3) normal variables (also_vars)
    if also_vars {
        if let Some(arr) = variables.as_array() {
            for v in arr {
                let Some(name) = v.get("name").and_then(|x| x.as_str()) else { continue; };
                // let has_placeholder =
                //     out.contains(&format!("${{{}:csv}}",  name)) ||
                //         out.contains(&format!("${{{}:text}}", name)) ||
                //         out.contains(&format!("${{{}:pipe}}", name))||
                //         out.contains(&format!("${{{}:regex}}", name));
                // if name == "sla" {
                //     info!("");
                // }
                let has_placeholder = out.contains(&format!("${{{}:",  name));
                if !has_placeholder { continue; }
                // if name == "sla" {
                //     info!("");
                // }
                // resolve value: current.value → query → query.query
                let mut value: Option<String> = v
                    .get("current").and_then(|c| c.get("value"))
                    .and_then(|vv| match vv {
                        Value::String(s) => Some(s.clone()),
                        Value::Array(a) if !a.is_empty() => a[0].as_str().map(|s| s.to_string()),
                        _ => None
                    });
                // if name == "sla" {
                //     info!("");
                // }
                // if value.is_none() {
                //     value = v.get("query")
                //         .and_then(|q| q.as_str().map(|s| s.to_string())
                //             .or_else(|| q.get("query").and_then(|x| x.as_str()).map(|s| s.to_string())));
                // }

                // $__all handling
                if let Some(Value::Array(opts)) = v.get("options") {
                    if let Some(ref mut val) = value {
                        if val == "$__all" {
                            let joined = opts.iter()
                                .filter(|o| !o.get("selected").and_then(|x| x.as_bool()).unwrap_or(false))
                                .filter_map(|o| o.get("value").and_then(|x| x.as_str()))
                                .join(",");
                            *val = joined;
                        }
                    }
                }
                // if name == "sla" {
                //     info!("");
                // }
                out = apply_var(&out, name, value.as_deref(), /*go_recursively*/ true, &pool).await;
            }
        }
    }
    // 4) Sabit-nokta döngüsü: yeni placeholder türemişse birkaç tur daha uygula
    const MAX_PASSES: usize = 6; // yeterli
    for _ in 0..MAX_PASSES {
        let before = out.clone();

        // global view variables tekrar
        if let Some(vs) = ALL_VIEW_VARIABLES.get() {
            for (k, v1) in vs.iter() {
                if before.contains(&format!("${{{}:csv}}", k))
                    || before.contains(&format!("${{{}:text}}", k))
                    || before.contains(&format!("${{{}:pipe}}", k))
                    || before.contains(&format!("${{{}:regex}}", k))
                {
                    out = apply_var(&out, k, Some(v1), false, pool).await;
                }
            }
        }

        // dashboard templating / normal değişkenler tekrar
        if also_vars {
            // istersen burada senin mevcut 3) bloğunu küçük bir yardımcıya çıkarıp çağır
            if let Some(arr) = variables.as_array() {
                for v in arr {
                    let Some(name) = v.get("name").and_then(|x| x.as_str()) else { continue; };
                    // let has_placeholder =
                    //     out.contains(&format!("${{{}:csv}}",  name)) ||
                    //         out.contains(&format!("${{{}:text}}", name)) ||
                    //         out.contains(&format!("${{{}:pipe}}", name)) ||
                    //         out.contains(&format!("${{{}:regex}}", name));
                    let has_placeholder = out.contains(&format!("${{{}",  name))  ;
                    if !has_placeholder { continue; }

                    // value çöz (mevcut mantığınla aynı)
                    let value: Option<String> = v.get("current")
                        .and_then(|c| c.get("value"))
                        .and_then(|vv| match vv {
                            Value::String(s) => Some(s.clone()),
                            Value::Array(a) if !a.is_empty() => a[0].as_str().map(|s| s.to_string()),
                            _ => None
                        });
                    if value.is_none() {
                        // value = v.get("query")
                        //     .and_then(|q| q.as_str().map(|s| s.to_string())
                        //         .or_else(|| q.get("query").and_then(|x| x.as_str()).map(|s| s.to_string())));
                        debug!("Value is none for {}",name,)
                    }
                    if let Some(val) = value {
                        out = apply_var(&out, name, Some(&val), false, pool).await;
                    }
                }
            }
        }

        if out == before || !out.contains("${") {
            break;
        }
    }

    if also_comments {
        out = replace_comments(&out)
    }
    normalize_in_blocks(&out)
}// :IN ile '[' arasındaki boşlukları da yakalar ve KORUR.
static IN_BLOCK_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?is)(?P<op>:\s*IN)(?P<sp>\s*)\[[^\[\]]*?\]").unwrap()
    //  (?i)  : case-insensitive
    //  (?s)  : '.' newline'ları da eşlesin
    //  (?P<op>): ':   IN' bölümünü (boşluk toleranslı) yakala
    //  (?P<sp>): IN ile '[' arasındaki boşluğu yakala (korumak için)
    //  \[[^\[\]]*?\] : ilk kapanan ']' e kadar içeriği al (temkinli)
});

pub fn normalize_in_blocks(s: &str) -> String {
    IN_BLOCK_RE.replace_all(s, "$op$sp[__const__]").into_owned()
}
// ====== Extractors ======
fn extract_from_targets<'a>(raw_sqls: &mut HashSet<String>, targets: impl IntoIterator<Item=&'a Value>) {
    for t in targets {
        if let Some(s) = t.get("rawSql").and_then(|v| v.as_str()) {
            raw_sqls.insert(s.trim().to_string());
        }
        if let Some(s) = t.get("rawSQL").and_then(|v| v.as_str()) {
            raw_sqls.insert(s.trim().to_string());
        }
        if let Some(s) = t.get("query").and_then(|v| v.as_str()) {
            raw_sqls.insert(s.trim().to_string());
        }
    }
}

fn extract_rawsqls_from_json(dashboard: &Value, all_library_panels: &[(String, String, String)]) -> HashSet<String> {
    let mut raw_sqls = HashSet::new();

    match dashboard {
        Value::Object(map) => {
            if let Some(Value::Array(targets)) = map.get("targets") {
                extract_from_targets(&mut raw_sqls, targets);
            }
            if let Some(Value::Array(panels)) = map.get("panels") {
                for panel in panels {
                    // library panel?
                    if let Some(lib) = panel.get("libraryPanel") {
                        if let Some(uid) = lib.get("uid").and_then(|v| v.as_str()) {
                            if let Some((_, _, model)) = all_library_panels.iter().find(|(u, _, _)| u == uid) {
                                if let Ok(js) = serde_json::from_str::<Value>(model) {
                                    if let Some(Value::Array(targets)) = js.get("targets") {
                                        extract_from_targets(&mut raw_sqls, targets);
                                    }
                                }
                            }
                        } else if let Some(Value::Array(targets)) = panel.get("targets") {
                            extract_from_targets(&mut raw_sqls, targets);
                        }
                    } else if let Some(Value::Array(targets)) = panel.get("targets") {
                        extract_from_targets(&mut raw_sqls, targets);
                    }
                }
            }
            if let Some(Value::Object(ann)) = map.get("annotations") {
                if let Some(Value::Array(list)) = ann.get("list") {
                    for a in list {
                        if let Some(t) = a.get("target") {
                            extract_from_targets(&mut raw_sqls, [t]);
                        }
                    }
                }
            }
            for v in map.values() {
                raw_sqls.extend(extract_rawsqls_from_json(v, all_library_panels));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                raw_sqls.extend(extract_rawsqls_from_json(item, all_library_panels));
            }
        }
        _ => {}
    };

    raw_sqls
}

async fn normalize_for_hash(input: &str,
                            variables: &Value,
                            force_debug: &bool,
                            is_dbg: &bool,
                            pool: &PgPool,) -> HashSet<String> {
    let mut set = HashSet::new();

    // raw
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let mut digest = format!("{:x}", hasher.finalize());
    set.insert(digest);

    // templated + stripped
    let mut replaced_view = replace_views_ex(input, variables, true, true, pool).await;
    replaced_view = replace_timestamp_block(&*replaced_view);
    // old single-column append removed; append_csv_full writes raw_sql,canonical,fingerprint below
    let mut replaced = strip_constants_fast(&replaced_view, variables, pool).await;
    replaced = normalize_grafana_variables_for_last(&*replaced);

    let mut collapsed = replace_space(replaced).to_lowercase()
        .replace(' ', "")
        .replace("'", "")
        .replace('\'', "")
        .replace('"', "")
        .replace(',', "")
        .replace('-', "")
        .replace("[-]", "[__const__]")
        .replace("+", "")
        .replace("*", "")
        .replace("*", "");

    // if *is_dbg && *force_debug {
    //     info!("{}",collapsed);
    // }

    hasher = Sha256::new();
    hasher.update(collapsed.as_bytes());
    digest = format!("{:x}", hasher.finalize());
    set.insert(digest);

    loop {
        let tmp = collapsed.replace("__const____const__", "__const__");
        if tmp == collapsed {
            break
        }
        collapsed = tmp;
    }


    if *is_dbg && *force_debug{
        info!("{}",collapsed);
    }

    hasher = Sha256::new();
    hasher.update(collapsed.as_bytes());
    digest = format!("{:x}", hasher.finalize());
    set.insert(digest.clone());

    // Collect: raw input, concrete SQL (vars substituted), canonical form, fingerprint
    let _ = append_csv_full(input, &replaced_view, &collapsed, &digest);

    set
}

fn append_csv(fp: &str) -> std::io::Result<()> {
    let path = match COLLECT_SQL_CSV.as_deref() {
        Some(p) => p,
        None => return Ok(()), // collection disabled
    };
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(f, "{}", fp)?;
    Ok(())
}

/// Append a full row: raw_sql, concrete_sql (vars substituted), canonical_form, fingerprint_hash
fn append_csv_full(raw_sql: &str, concrete_sql: &str, canonical: &str, fingerprint: &str) -> std::io::Result<()> {
    let path = match COLLECT_SQL_CSV.as_deref() {
        Some(p) => p,
        None => return Ok(()),
    };
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    // TSV-style: replace newlines/tabs with literal escapes so each row is one line
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
         .replace('\t', "\\t")
         .replace('\r', "")
         .replace('\n', "\\n")
    };
    writeln!(f, "{}\t{}\t{}\t{}", esc(raw_sql), esc(concrete_sql), esc(canonical), fingerprint)?;
    Ok(())
}

// ====== MAIN PIPELINE ======
#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let start = Instant::now();
    tracing_subscriber::fmt().with_env_filter("info").init();

    // db.py ile aynı varsayılanlar (PG_HOST, PG_PORT, vs.)
    // Connection settings come from the environment; host and password have no default.
    let host = env::var("PG_HOST").map_err(|_| anyhow::anyhow!("PG_HOST must be set"))?;
    let port = env::var("PG_PORT").unwrap_or_else(|_| "5432".to_string());
    let user = env::var("PG_USER").unwrap_or_else(|_| "postgres".to_string());
    let pass = env::var("PG_PASS").map_err(|_| anyhow::anyhow!("PG_PASS must be set"))?;
    let db   = env::var("PG_DB").unwrap_or_else(|_| "grafana".to_string());

    let url = format!("postgres://{}:{}@{}:{}/{}", user, pass, host, port, db);
    let pool = PgPool::connect(&url).await?;

    // Write CSV header if collection is enabled
    if let Some(path) = COLLECT_SQL_CSV.as_deref() {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        writeln!(f, "raw_sql\tconcrete_sql\tcanonical\tfingerprint")?;
        info!("SQL collection enabled → {}", path);
    }

    let dash_filter ="%";//"Quality of Service%%Main Dashboard 2";
    let force_debug = false;
    // Python __main__ ile aynı sıra: dashboards → library_panels → all_view_variables
    let dashboards = exec_dashboards(&pool,dash_filter).await?;
    let library_panels = exec_library_panels(&pool).await?;
    let all_view_variables = exec_view_vars(&pool).await?;

    // global cache’leri doldurma (eğer OnceCell kullanıyorsanız):
    if let Some(_) = crate::ALL_VIEW_VARIABLES.get() {
        // zaten set edilmiş olabilir, sorun değil
    } else {
        crate::ALL_VIEW_VARIABLES.set(std::sync::Arc::new(all_view_variables.clone())).ok();
    }
    if let Some(_) = crate::ALL_LIBRARY_PANELS.get() {
    } else {
        crate::ALL_LIBRARY_PANELS.set(std::sync::Arc::new(
            library_panels.iter().map(|r| (r.uid.clone(), r.name.clone(), r.model.clone())).collect()
        )).ok();
    }
    if ALL_VIEW_VARIABLES_NAME.get().is_none() {
        let set: HashSet<String> = ALL_VIEW_VARIABLES
            .get()
            .map(|v| v.iter().map(|(k, _)| k.clone()).collect())
            .unwrap_or_default();
        let _ = ALL_VIEW_VARIABLES_NAME.set(Arc::new(set));
    }
    if EXEC_VIEWS_CACHE.get().is_none() {
        let _ = EXEC_VIEWS_CACHE.set(DashMap::new());
    }

    // Python’daki gibi force_debug=False
    if let Err(e) = populate_grafana_sql_hashes(&dashboards,  force_debug,&pool).await {
        error!("{e}");
    }
    let elapsed = start.elapsed();
    println!("Total time: {:.3?}", elapsed);
    Ok(())
}

// ------- SQLX sürümleri (stub’ların yerine) -------

async fn exec_dashboards(pool: &PgPool, dash_filter: &str) -> anyhow::Result<Vec<DashboardRow>> {
    let sql = format!(r#"SELECT uid, title, data FROM dashboard WHERE data IS NOT NULL AND title like '{}'"#,dash_filter);
    let rows = sqlx::query(&*sql)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|row| DashboardRow {
        uid: row.get::<String, _>("uid"),
        title: row.get::<String, _>("title"),
        data: row.get::<String, _>("data"),
    }).collect())
}

async fn exec_library_panels(pool: &PgPool) -> anyhow::Result<Vec<LibraryPanelRow>> {
    let rows = sqlx::query(r#"SELECT uid, name, model FROM library_element"#)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|row| LibraryPanelRow {
        uid: row.get::<String, _>("uid"),
        name: row.get::<String, _>("name"),
        model: row.get::<String, _>("model"),
    }).collect())
}

async fn exec_view_vars(pool: &PgPool) -> anyhow::Result<Vec<ViewVarKV>> {
    let rows = sqlx::query(r#"SELECT k, v1 FROM maya_global_settings WHERE k LIKE 'view_%'"#)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|row| {
        (row.get::<String,_>("k"), row.get::<String,_>("v1"))
    }).collect())
}
/// dashboards: Vec<(uid_dash, title, data_json_string)>


pub async fn scan_library_panels_and_process(
    dashboards: &[DashboardRow],
    force_debug: bool,
    pool: &PgPool,
    tx: &Sender<Work>,
) -> Result<()> {
    // 1) Dashboards'u bir kez parse et (hatalıları atla, logla)
    let parsed: Vec<(String, String, Value)> = dashboards
        .iter()
        .filter_map(|d| {
            match serde_json::from_str::<Value>(&d.data) {
                Ok(js) => Some((d.uid.clone(), d.title.clone(), js)),
                Err(e) => {
                    error!("[{}] invalid JSON: {e}", d.title);
                    None
                }
            }
        })
        .collect();

    // Paylaşımlı referans
    let parsed_dashboards = Arc::new(parsed);

    // 2) Library panel listesini al
    let all = ALL_LIBRARY_PANELS
        .get()
        .map(|v| v.as_slice())
        .unwrap_or(&[]);

    // Eşzamanlılık limitleri
    let lib_concurrency = 16usize;
    let dash_concurrency = 32usize;

    let pool_root = pool.clone();
    let tx_root = tx.clone();
    let pds_root = Arc::clone(&parsed_dashboards);

    // 3) Library panelleri paralel tara
    stream::iter(all.iter().cloned())
        .for_each_concurrent(lib_concurrency, move |(uid_s, name_s, model_s)| {
            let pool = pool_root.clone();
            let tx = tx_root.clone();
            let pds = Arc::clone(&pds_root);

            async move {
                let is_dbg = model_s.contains("--DEBUG--");
                let do_it = !force_debug || is_dbg;
                if !do_it {
                    return;
                }

                // 4) Bu library paneli kullanan dashboardları paralel tara
                stream::iter(pds.iter())
                    .for_each_concurrent(dash_concurrency, |(_, _, js)| {
                        let pool = pool.clone();
                        let tx = tx.clone();
                        // referanslar: move yok; String taşımıyoruz
                        let uid_s_ref: &str = uid_s.as_str();
                        let name_s_ref: &str = name_s.as_str();
                        let model_s_ref: &str = model_s.as_str();

                        async move {
                            if let Some(panels) = js.get("panels").and_then(|p| p.as_array()) {
                                // hızlı eşleşme kontrolü
                                let mut matched = false;
                                for panel in panels {
                                    let lib_uid = panel
                                        .get("libraryPanel")
                                        .and_then(|lp| lp.get("uid"))
                                        .and_then(|u| u.as_str());
                                    if lib_uid == Some(uid_s_ref) {
                                        matched = true;
                                        break;
                                    }
                                }
                                if matched {
                                    let lib_name = format!("library:{name_s_ref}");
                                    process_item(
                                        &lib_name,
                                        model_s_ref,
                                        Some(js),
                                        force_debug,
                                        &pool,
                                        &tx,
                                    )
                                        .await;
                                }
                            }
                        }
                    })
                    .await;

                // 5) Library paneli ayrıca standalone da işle
                let lib_name = format!("library:{name_s}");
                process_item(&lib_name, model_s.as_str(), None, force_debug, &pool, &tx).await;
            }
        })
        .await;

    // Bu fonksiyonda tx'i düşürme; üst katman flush zamanını kontrol etsin.
    Ok(())
}


const MAX_PAYLOAD: usize = 3_000_000; // bytes

pub async fn send_hashes_batched(
    client: &mut maya_jwt_bloom::maya_jwt_bloom_client::MayaJwtBloomClient<tonic::transport::Channel>,
    hashes: Arc<DashSet<String>>, // adjust to your real type
    concurrency: usize,
) -> anyhow::Result<()> {
    let est_per_hash = 9; // rough estimate
    let batch_size = MAX_PAYLOAD / est_per_hash;

    // Collect keys once
    let all_hashes: Vec<String> = hashes.iter().map(|e| e.key().clone()).collect();
    let total = all_hashes.len();

    if total == 0 {
        info!("No hashes to send.");
        return Ok(());
    }

    info!("Preparing to send {total} hashes in batches of {batch_size}");

    // Split into fixed-size chunks and stream them concurrently
    stream::iter(all_hashes.chunks(batch_size).enumerate())
        .map(|(batch_idx, chunk)| {
            let mut client = client.clone();
            let reqs: Vec<maya_jwt_bloom::AddRequest> = chunk
                .iter()
                .map(|h| maya_jwt_bloom::AddRequest {
                    subject: h.clone(),
                    bucket: MAYA_BLOOM_FILTER_BUCKET.to_string(),
                })
                .collect();

            async move {
                let req = maya_jwt_bloom::MultiAddRequest { requests: reqs.clone() };

                if let Err(e) = client.multi_add(tonic::Request::new(req)).await {
                    error!("[MultiAdd batch {batch_idx}] error: {e:?}");
                    return Err(e);
                }

                // Optional sanity check on first element in this batch
                if let Some(first) = reqs.first() {
                    let check = maya_jwt_bloom::CheckRequest {
                        subject: first.subject.clone(),
                        bucket: first.bucket.clone(),
                    };
                    if let Err(e) = client.check(tonic::Request::new(check)).await {
                        error!("[Check batch {batch_idx}] error: {e:?}");
                    }
                }

                info!("Sent batch {batch_idx} ({} hashes)", chunk.len());
                Ok::<(), tonic::Status>(())
            }
        })
        .buffer_unordered(concurrency)
        .collect::<Vec<_>>()
        .await;

    info!("Finished sending {total} distinct hashes to bloom filter (concurrency={concurrency})");
    Ok(())
}

async fn populate_grafana_sql_hashes(
    dashboards: &[DashboardRow],
    force_debug: bool,
    pool: &PgPool,
) -> Result<()> {
    // ---- bounded channel (backpressure instead of OOM) ----
    let (tx, mut rx) = mpsc::channel::<Work>(1024);
    let counter = Arc::new(AtomicUsize::new(0));


    // gRPC client
    let mut client = maya_jwt_bloom::maya_jwt_bloom_client::MayaJwtBloomClient::connect(
        format!("http://{}", *MAYA_BLOOM_FILTER_SERVER)
    ).await?;

    // // Cache library panels tuple for fast lookup
    // let lp_tuples: Vec<(String, String, String)> = library_panels
    //     .iter()
    //     .map(|r| (r.uid.clone(), r.name.clone(), r.model.clone()))
    //     .collect();

    // where consumers will put their results
    let hashes = Arc::new(DashSet::<String>::new());

    // limit parallel normalize/hash to #cpus (or whatever)
    let concurrency =num_cpus::get().max(1);
    let sem = Arc::new(Semaphore::new(concurrency));

    // cloneables for the consumer
    let pool_c = pool.clone();
    let hashes_c = hashes.clone();
    let c1 = Arc::clone(&counter);
    // ---- consumer task: pulls from channel, spawns up to `concurrency` workers ----
    let consumer = tokio::spawn(async move {

        while let Some(Work { sql_variant, vars, is_dbg }) = rx.recv().await {
            let c = Arc::clone(&c1);

            // acquire a slot; if all are busy, this await will backpressure
            let permit = sem.clone().acquire_owned().await.expect("semaphore");
            let pool = pool_c.clone();
            let hashes = hashes_c.clone();
            let vars = vars; // move into task
            //if(!force_debug || (force_debug && is_dbg)) {
                tokio::spawn(async move {
                    // Do the heavy work here:
                    // normalize_for_hash returns a set (parity with your Python)

                    let set = normalize_for_hash(&sql_variant, &vars, &force_debug, &is_dbg, &pool).await;
                    let num_hash = hashes.len();

                    for h in set {
                        hashes.insert(h);
                    }
                    let num_hash_later = hashes.len();
                    let mut i: usize = 0;
                    if num_hash_later == num_hash {
                        i = c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    };
                    if num_hash_later % 1000 == 0 || (i > 0 && i % 1000 == 0) {
                        info!("Current size: {} / All : {}",num_hash_later, num_hash_later + c.load(std::sync::atomic::Ordering::Relaxed));
                    };

                    // release slot
                    drop(permit);
                });
            //};
        }

        // wait for all in-flight workers to finish by acquiring all permits
        let _ = sem.clone().acquire_many_owned(concurrency as u32).await;
    });

    // Iterate dashboards
    let pool_cloned = pool.clone();
    let tx_root = tx.clone(); // root’u da elde tutuyoruz

    // dashboards: Vec<Dashboard> varsayımıyla
    stream::iter(dashboards.into_iter())
        .for_each_concurrent(concurrency, |d| {
            let pool = pool_cloned.clone();
            let tx = tx_root.clone();
            let force_debug = force_debug;
            let data = d.data.clone(); // async move içine veri taşı
            async move {
                // HATA YÖNETİMİ: process_item Result döndürüyorsa burada ele al
                process_item("", &data, None, force_debug, &pool, &tx).await ;
            }
        })
        .await;

    // üretim bittiğini alıcıya bildirmek için sender’ı düşür
    drop(tx_root);
    // receiver tarafında join/flush bekle (ör. tüketici task’ınız varsa onun tamamlanmasını bekleyin)

    // Also process standalone library panels
    // for lp in library_panels {
    //     let is_dbg = lp.model.contains("--DEBUG--");
    //     if !force_debug || (force_debug && is_dbg) {
    //         process_item("", &lp.model, &mut works, None, force_debug, &pool).await;
    //         works.push(("".parse()?, lp.model.clone(), force_debug));
    //     }
    // }
    let _ = scan_library_panels_and_process(dashboards,  force_debug, &pool,&tx).await;
    // for (sql, vars, is_dbg) in works.drain(..) {
    //     if let Err(e) = tx.send(Work { sql_variant: sql, vars, is_dbg }).await {
    //         error!("channel closed while sending work: {e}");
    //         break;
    //     }
    // }
    drop(tx);
    // wait consumers to finish
    let _ = consumer.await;
    //
    // let concurrency = num_cpus::get(); // ya da sabit bir sayı
    // // Parallel hashing
    // let hashes_and_counts: Vec<(HashSet<String>, usize)> =
    // futures::stream::iter(works.into_iter().enumerate().map(|(i, unit)| {
    //     let pool = pool.clone(); // gerekiyorsa
    //     async move {
    //         // Parse as JSON if possible to extract targets again (panel JSON); otherwise treat as raw SQL
    //        let (name,js,force_debug) = unit;
    //         // if let Ok(js) = serde_json::from_str::<Value>(js) {
    //             let vars = js.get("templating").and_then(|t| t.get("list")).cloned().unwrap_or(Value::Array(vec![]));
    //             let targets = extract_rawsqls_from_json(&js, &[]);
    //             let mut batch: HashSet<String> = HashSet::new();
    //             let mut total = 0usize;
    //             for t in targets {
    //                 let set = normalize_for_hash(&t, &vars, force_debug, &pool).await;
    //                 batch.extend(set);
    //                 total += 2; // parity with python returns (two hashes per input)
    //             }
    //             (batch, total)
    //         // } else {
    //         //     // treat as single SQL
    //         //     let vars = Value::Array(vec![]);
    //         //     let set = normalize_for_hash(&*unit, &vars, force_debug, &pool).await;
    //         //     (set, 2)
    //         // }
    //     }
    // }))
    //     .buffer_unordered(concurrency)
    //     .collect::<Vec<_>>()
    //     .await;
    // let all_hashes: Vec<String> = hashes.iter().map(|e| e.key().clone()).collect();
    let _ = send_hashes_batched(&mut client, hashes, concurrency).await;
    // let total = all_hashes.len();
    //
    // // You can batch these if you have limits; here we send as one MultiAdd
    // if !all_hashes.is_empty() {
    //     let add_reqs: Vec<maya_jwt_bloom::AddRequest> = all_hashes
    //         .iter()
    //         .map(|h| maya_jwt_bloom::AddRequest {
    //             subject: h.clone(),
    //             bucket: MAYA_BLOOM_FILTER_BUCKET.to_string(),
    //         })
    //         .collect();
    //
    //     let req = maya_jwt_bloom::MultiAddRequest { requests: add_reqs.clone() };
    //     if let Err(e) = client.multi_add(tonic::Request::new(req)).await {
    //         error!("[MultiAdd] error: {e:?}");
    //     }
    //
    //     // optional Check sanity probe
    //     if let Some(first) = add_reqs.first() {
    //         let check = pb::maya_jwt_bloom::CheckRequest {
    //             subject: first.subject.clone(),
    //             bucket: first.bucket.clone(),
    //         };
    //         let _ = client.check(tonic::Request::new(check)).await;
    //     }
    // }
    //
    // info!("Sent {} distinct hashes to bloom filter (concurrency={})", total, concurrency);
    Ok(())
}
// async fn populate_grafana_sql_hashes_old(
//     dashboards: &[DashboardRow],
//     library_panels: &[LibraryPanelRow],
//     _all_view_variables: &[ViewVarKV],
//     force_debug: bool,
//     pool: &PgPool,
// ) -> Result<()> {
//     // gRPC client
//     let mut client = maya_jwt_bloom::maya_jwt_bloom_client::MayaJwtBloomClient::connect(
//         format!("http://{}", *MAYA_BLOOM_FILTER_SERVER)
//     ).await?;
//
//     // Cache library panels tuple for fast lookup
//     let lp_tuples: Vec<(String, String, String)> = library_panels
//         .iter()
//         .map(|r| (r.uid.clone(), r.name.clone(), r.model.clone()))
//         .collect();
//
//     let mut works: Vec<String> = Vec::new(); // work items: normalized SQLs (or templates)
//
//     // Iterate dashboards
//     for d in dashboards {
//         if let Ok(js) = serde_json::from_str::<Value>(&d.data) {
//             let vars = js.get("templating").and_then(|t| t.get("list")).cloned().unwrap_or(Value::Array(vec![]));
//
//             let mut raw_sqls = extract_rawsqls_from_json(&js, &lp_tuples);
//             // additional SQLs
//             raw_sqls.insert(
//                 "select quote_ident(column_name) as \"column\", data_type as \"type\" \
//                  from information_schema.columns where quote_ident(table_name) = 'site';"
//                     .to_string(),
//             );
//
//             // variables block queries
//             raw_sqls.extend(extract_variable_queries(&js, &vars));
//
//             for s in raw_sqls {
//                 let cleaned = replace_comments(&s);
//                 let is_dbg = cleaned.contains("--DEBUG--") || cleaned.contains("--debug--");
//
//                 if !force_debug || (force_debug && is_dbg) {
//                     works.push(cleaned);
//                 }
//             }
//         }
//     }
//
//     // Also process standalone library panels
//     for lp in library_panels {
//         let is_dbg = lp.model.contains("--DEBUG--");
//         if !force_debug || (force_debug && is_dbg) {
//             works.push(lp.model.clone());
//         }
//     }
//     let concurrency = num_cpus::get(); // ya da sabit bir sayı
//     // Parallel hashing
//     let hashes_and_counts: Vec<(HashSet<String>, usize)> =
//         futures::stream::iter(works.into_iter().enumerate().map(|(i, unit)| {
//             let pool = pool.clone(); // gerekiyorsa
//             async move {
//                 // Parse as JSON if possible to extract targets again (panel JSON); otherwise treat as raw SQL
//                 if let Ok(js) = serde_json::from_str::<Value>(&*unit) {
//                     let vars = js.get("templating").and_then(|t| t.get("list")).cloned().unwrap_or(Value::Array(vec![]));
//                     let targets = extract_rawsqls_from_json(&js, &[]);
//                     let mut batch: HashSet<String> = HashSet::new();
//                     let mut total = 0usize;
//                     for t in targets {
//                         let set = normalize_for_hash(&t, &vars, force_debug, &pool).await;
//                         batch.extend(set);
//                         total += 2; // parity with python returns (two hashes per input)
//                     }
//                     (batch, total)
//                 } else {
//                     // treat as single SQL
//                     let vars = Value::Array(vec![]);
//                     let set = normalize_for_hash(&*unit, &vars, force_debug, &pool).await;
//                     (set, 2)
//                 }
//             }
//         }))
//             .buffer_unordered(concurrency)
//             .collect::<Vec<_>>()
//             .await;
//
//     let mut total = 0usize;
//     let mut all_hashes: HashSet<String> = HashSet::new();
//     for (set, cnt) in hashes_and_counts {
//         all_hashes.extend(set);
//         total += cnt;
//     }
//
//     // gRPC: MultiAdd
//     let add_reqs: Vec<maya_jwt_bloom::AddRequest> = all_hashes.clone()
//         .into_iter()
//         .map(|h| maya_jwt_bloom::AddRequest { subject: h, bucket: MAYA_BLOOM_FILTER_BUCKET.to_string() })
//         .collect();
//
//     if !add_reqs.is_empty() {
//         let req = maya_jwt_bloom::MultiAddRequest { requests: add_reqs.clone() };
//         if let Err(e) = client.multi_add(tonic::Request::new(req)).await {
//             error!("[MultiAdd] error: {e:?}");
//         }
//         // after MultiAdd succeeds:
//         if let Some(first) = add_reqs.first() {
//             // Build the correct request type for the Check RPC
//             let check = pb::maya_jwt_bloom::CheckRequest {
//                 subject: first.subject.clone(),
//                 bucket: first.bucket.clone(),
//             };
//             // call check with CheckRequest (not AddRequest)
//             let _ = client.check(tonic::Request::new(check)).await;
//         }
//     }
//
//     info!("Sent {total} rawSQLs, {} distinct hashes to bloom filter", all_hashes.len());
//     Ok(())
// }
// ====== extract_variable_queries (ported) ======
fn extract_variable_queries(variables: &Value) -> HashSet<String> {
    let mut sqls = HashSet::new();
    let ds_types = ["prometheus", "trino-datasource", "quickwit-datasource"];

    let vars = variables.as_array().cloned().unwrap_or_default();
    for var in vars {
        let mut queries: Vec<Value> = vec![];
        for key in ["query", "expr", "rawSQL", "rawSql", "rawsql"] {
            if let Some(v) = var.get(key).cloned() {
                queries.push(v);
            }
        }
        for mut q in queries {
            // unwrap nested {"query": "..."} forms
            if q.is_object() {
                if let Some(inner) = q.get("query") {
                    q = inner.clone();
                }
            }
            let Some(qs) = q.as_str().map(|s| s.to_string()) else { continue; };
            let q_strip = qs.trim().to_string();

            // is sql-like?
            let is_sql_like = q_strip.to_lowercase().replace("--debug--", "").trim().starts_with("select")
                || q_strip.starts_with('$');

            let ds_type = var
                .get("datasource")
                .and_then(|d| d.get("type"))
                .and_then(|t| t.as_str());

            if is_sql_like || ds_type.map(|t| ds_types.contains(&t)).unwrap_or(false) {
                sqls.insert(q_strip);
            } else if let Some(dt) = ds_type {
                if !q_strip.starts_with("data:") {
                    error!("Query not SELECT or unsupported datasource({dt}): {q_strip}");
                }
            }
        }
    }
    sqls
}
