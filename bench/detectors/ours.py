"""
Fingerprint-based SQL injection detector.

Python port of the regex canonicalization pipeline from src/main.rs.
Detection: canonicalize SQL -> SHA-256 -> check allowlist (Bloom filter in prod, set here).
"""

import hashlib
import json
import re
from typing import Any, Set

# --- Regex constants (mirrors src/main.rs:59-99) ---

SINGLE_QUOTED_STRING = re.compile(r"'([^']|'')*?'")
DOUBLE_QUOTED_STRING = re.compile(r'"([^"\\]|\\.)*?"')
NUMERIC_CONSTANT = re.compile(r"\b\d+(\.\d+)?[smhdMy]?\b")
BOOLEAN_NULL = re.compile(r"\b(true|false|null)\b", re.IGNORECASE)
TIMESTAMP_LITERAL = re.compile(r"(?i)TIMESTAMP\s*'[^']*'")
CAST_EXPRESSION = re.compile(r"(?i)CAST\s*\([^)]*\)")
ARRAY_LITERAL = re.compile(r"(?i)ARRAY\s*\[[^\]]*\]")
MAP_LITERAL = re.compile(r"(?i)MAP\s*\([^)]*\)")
UUID_PATTERN = re.compile(
    r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
    re.IGNORECASE,
)
MULTI_CONST = re.compile(r"(__CONST__\s*){2,}")
CONST = "__CONST__"

# Finds JSON bodies embedded in SQL as a Quickwit catalog table name:
#   FROM|JOIN catalog.db.schema.table."{...}"
# Only this shape is real JSON. InfluxDB Flux bodies and Postgres SQL
# bodies in the same query-in-table-name position must fall through to
# the outer canonicalizer; the body capture requires a literal `{` start.
# Trino `raw_query(query => '...')` args are Lucene DSL and NOT processed
# here. See project_raw_query_semantics memory note for the full story.
JSON_ENVELOPE = re.compile(
    r"""
    (?:FROM|JOIN)\s+
    (?:quickwit|maya_tenant|maya_envanter|maya_grafana)\.
    (?:[A-Za-z_][A-Za-z0-9_]*\.){0,2}[A-Za-z_][A-Za-z0-9_]*
    \."(?P<blob>\{(?:[^"]|"")*?\})"
    """,
    re.IGNORECASE | re.VERBOSE,
)


# --- Agg-aware key classification (mirrors main.rs) ---
STRUCTURAL_KEYS = frozenset([
    "field", "order", "missing", "start_timestamp", "end_timestamp",
    "aggs", "aggregations", "terms", "avg", "sum", "min", "max",
    "cardinality", "histogram", "date_histogram", "filters", "range",
    "composite", "nested", "reverse_nested", "significant_terms",
    "percentiles", "stats", "extended_stats", "value_count", "top_hits",
    "filter", "global", "sampler", "adjacency_matrix",
    "bool", "must", "must_not", "should", "match", "match_phrase",
    "term", "exists", "prefix", "wildcard", "regexp", "fuzzy",
    "and", "or", "not", "in",
    "type", "sort", "_source", "query", "agg_type",
])
PARAMETER_KEYS = frozenset([
    "size", "interval", "fixed_interval", "calendar_interval",
    "min_doc_count", "shard_size", "missing_bucket", "offset",
    "format", "time_zone", "include", "exclude",
    "precision_threshold", "sigma", "percents", "keyed",
    "number_of_significant_value_digits", "from", "to",
    "mask", "background_filter",
])
DANGEROUS_KEYS = frozenset([
    "script", "inline", "painless", "params",
])


def scrub_json_value(val: Any) -> Any:
    """Recursively normalize JSON values with agg-aware key classification.

    Structural keys: preserve value (skeleton).
    Parameter keys: replace value with __CONST__.
    Dangerous keys: replace value with __DANGEROUS__.
    Others: recurse into children.
    """
    if isinstance(val, dict):
        out = {}
        for k, v in val.items():
            if k == "query" and isinstance(v, str):
                # Embedded SQL/DSL string: canonicalize constants inside
                norm = NUMERIC_CONSTANT.sub(CONST, v)
                norm = BOOLEAN_NULL.sub(CONST, norm)
                norm = ARRAY_LITERAL.sub("ARRAY[__CONST__]", norm)
                norm = norm.replace(":* ", ":__CONST__* ")
                out[k] = normalize_uuid_and_numbers(norm)
            elif k in STRUCTURAL_KEYS:
                if isinstance(v, dict) or isinstance(v, list):
                    out[k] = scrub_json_value(v)  # recurse into structure
                else:
                    out[k] = v  # preserve leaf as-is
            elif k in PARAMETER_KEYS:
                out[k] = CONST
            elif k in DANGEROUS_KEYS:
                out[k] = "__DANGEROUS__"
            else:
                out[k] = scrub_json_value(v)
        return out
    if isinstance(val, list):
        return [scrub_json_value(v) for v in val]
    return CONST


def scrub_sql_json(sql: str) -> str:
    """Rewrite every catalog-path JSON body to its scrubbed canonical form.

    Trino's catalog-path form doubles inner `"` to `""` because the blob
    sits inside a `"..."` identifier. We unescape `""` -> `"` before
    parsing and re-escape after re-serializing. Bodies that don't parse
    as JSON are left as-is; the outer SQL canonicalizer still runs on them.
    """
    if "{" not in sql:
        return sql

    def _replace(match: re.Match) -> str:
        raw_blob = match.group("blob")
        unescaped = raw_blob.replace('""', '"')
        try:
            parsed = json.loads(unescaped)
        except (ValueError, TypeError):
            return match.group(0)
        scrubbed = json.dumps(scrub_json_value(parsed), separators=(",", ":"))
        reescaped = scrubbed.replace('"', '""')
        full = match.group(0)
        return full.replace(raw_blob, reescaped, 1)

    return JSON_ENVELOPE.sub(_replace, sql)


def strip_constants(sql: str) -> str:
    """Mirrors strip_constants_fast() from main.rs:773-788."""
    s = TIMESTAMP_LITERAL.sub("TIMESTAMP '__CONST__'", sql)
    s = SINGLE_QUOTED_STRING.sub("'__CONST__'", s)
    s = DOUBLE_QUOTED_STRING.sub('"__CONST__"', s)
    s = NUMERIC_CONSTANT.sub(CONST, s)
    s = BOOLEAN_NULL.sub(CONST, s)
    s = ARRAY_LITERAL.sub("ARRAY[__CONST__]", s)
    s = MAP_LITERAL.sub("MAP(__CONST__)", s)
    s = CAST_EXPRESSION.sub("CAST(__CONST__)", s)
    return s


def normalize_uuid_and_numbers(s: str) -> str:
    """Mirrors normalize_uuid_and_numbers() from main.rs:618-624."""
    s = UUID_PATTERN.sub(CONST, s)
    s = NUMERIC_CONSTANT.sub(CONST, s)
    s = re.sub(r"\s+", " ", s).strip()
    while "__CONST__ __CONST__" in s:
        s = s.replace("__CONST__ __CONST__", CONST)
    s = s.replace("__CONST____CONST__", CONST)
    return s


def isolate_comments(sql: str) -> str:
    """Isolate block (/* */) and line (-- , #) comments onto their own lines,
    skipping content inside string literals."""
    out = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        # single-quoted string
        if ch == "'":
            out.append(ch); i += 1
            while i < n:
                if sql[i] == "'":
                    out.append("'"); i += 1
                    if i < n and sql[i] == "'":
                        out.append("'"); i += 1
                    else:
                        break
                else:
                    out.append(sql[i]); i += 1
        # double-quoted identifier
        elif ch == '"':
            out.append(ch); i += 1
            while i < n and sql[i] != '"':
                out.append(sql[i]); i += 1
            if i < n:
                out.append('"'); i += 1
        # block comment
        elif ch == '/' and i + 1 < n and sql[i + 1] == '*':
            out.append('\n'); i += 2
            while i + 1 < n and not (sql[i] == '*' and sql[i + 1] == '/'):
                i += 1
            if i + 1 < n: i += 2
            out.append('\n')
        # line comment --
        elif ch == '-' and i + 1 < n and sql[i + 1] == '-':
            out.append('\n')
            while i < n and sql[i] != '\n':
                out.append(sql[i]); i += 1
        # MySQL # comment
        elif ch == '#':
            out.append('\n')
            while i < n and sql[i] != '\n':
                out.append(sql[i]); i += 1
        else:
            out.append(ch); i += 1
    return ''.join(out)


def replace_comments(sql: str) -> str:
    """Isolate comments then strip comment-only lines."""
    isolated = isolate_comments(sql)
    return '\n'.join(
        l for l in isolated.splitlines()
        if not l.lstrip().startswith(('--', '//', '#'))
    )


def canonicalize(sql: str) -> str:
    """
    Full canonicalization pipeline (mirrors normalize_for_hash, main.rs:1175-1236).
    Strips comments, constants, collapses whitespace/punctuation, lowercases.
    """
    s = replace_comments(sql)
    s = scrub_sql_json(s)
    s = strip_constants(s)
    s = normalize_uuid_and_numbers(s)
    # Collapse: lowercase, strip whitespace + punctuation (main.rs:1197-1207)
    s = s.lower()
    for ch in (" ", "'", '"', ",", "-", "+", "*"):
        s = s.replace(ch, "")
    # Merge consecutive __const__
    while "__const____const__" in s:
        s = s.replace("__const____const__", "__const__")
    return s


def fingerprint(sql: str) -> str:
    """Canonicalize then SHA-256."""
    return hashlib.sha256(canonicalize(sql).encode()).hexdigest()


MIN_CANONICAL_LEN = 8


def classify(sql: str) -> str | None:
    """
    Canonicalize once. Return the fingerprint, or None when the canonical
    form is shorter than MIN_CANONICAL_LEN, meaning the query should be
    auto-flagged as suspicious without consulting the allowlist. Training
    also uses this to refuse enrollment of trivial fragments that would
    otherwise collide with attack fragments like `--` or bare keywords.
    """
    canon = canonicalize(sql)
    if len(canon) < MIN_CANONICAL_LEN:
        return None
    return hashlib.sha256(canon.encode()).hexdigest()


class FingerprintDetector:
    """
    Allowlist-based detector.
    Training phase: build allowlist from known-good SQL.
    Detection: if fingerprint not in allowlist -> flag as SQLi.
    """

    def __init__(self):
        self.allowlist: Set[str] = set()

    def train(self, benign_sqls: list[str]):
        """Build allowlist from benign corpus, refusing short-canonical rows."""
        self.allowlist = set()
        for sql in benign_sqls:
            fp = classify(sql)
            if fp is not None:
                self.allowlist.add(fp)

    def detect(self, sql: str) -> bool:
        """Returns True if SQL is flagged as injection (not in allowlist)."""
        fp = classify(sql)
        if fp is None:
            return True
        return fp not in self.allowlist

    @property
    def name(self) -> str:
        return "Ours (fingerprint)"

    @property
    def needs_training(self) -> bool:
        return True
