"""SQL / SQLi payload detection for corpus cleaning.

Two levels:
  - is_sql_statement(): strict; must start with a SQL verb. Use for benign
    corpora that get added to the fingerprint allowlist.
  - is_sql_or_payload(): loose; accepts injection fragments that contain
    any SQL-ish token. Use for malicious corpora.
"""

import re

# Strong SQL patterns: look for verb + clause anchor that cannot appear
# in natural-language logs. A log line like "Clock Select is Midplane" will
# not match because it lacks a FROM/INTO/SET/TABLE anchor.
_SQL_PATTERNS = [
    # Leading SELECT / WITH (covers scalar selects like `select 1`)
    re.compile(r"^\s*\(*\s*select\s+(?:distinct\s+|all\s+|top\s+\d+\s+)?"
               r"[\w\*`\"'\(\-\+]", re.IGNORECASE),
    re.compile(r"^\s*\(*\s*with\s+\w+\s*(?:\([^)]*\)\s*)?as\s*\(", re.IGNORECASE),
    # Embedded SELECT...FROM (for templates with leading legal notice)
    re.compile(r"\b(?:select|with)\b[\s\S]{0,4000}?\bfrom\b", re.IGNORECASE),
    re.compile(r"\binsert\s+(?:ignore\s+)?into\b", re.IGNORECASE),
    re.compile(r"\bupdate\b\s+[\w\.\"`]+\s+set\b", re.IGNORECASE),
    re.compile(r"\bdelete\s+from\b", re.IGNORECASE),
    re.compile(r"\bcreate\s+(?:or\s+replace\s+)?(?:temporary\s+|global\s+|local\s+)?"
               r"(?:table|view|index|sequence|function|procedure|trigger|"
               r"database|schema|materialized\s+view)\b", re.IGNORECASE),
    re.compile(r"\bdrop\s+(?:table|view|index|sequence|function|procedure|"
               r"trigger|database|schema)\b", re.IGNORECASE),
    re.compile(r"\balter\s+(?:table|view|database|schema|sequence)\b", re.IGNORECASE),
    re.compile(r"\btruncate\s+(?:table\s+)?\w+", re.IGNORECASE),
    re.compile(r"\bmerge\s+into\b", re.IGNORECASE),
    re.compile(r"\breplace\s+into\b", re.IGNORECASE),
    re.compile(r"\bcall\s+\w+\s*\(", re.IGNORECASE),
    re.compile(r"\bshow\s+(?:tables|databases|schemas|columns|create|full|variables|status)\b",
               re.IGNORECASE),
    re.compile(r"\bexplain\s+(?:analyze\s+|verbose\s+)?(?:select|insert|update|delete|with)\b",
               re.IGNORECASE),
    re.compile(r"\b(?:grant|revoke)\s+\w+\s+on\b", re.IGNORECASE),
    re.compile(r"\bset\s+\w+\s*=", re.IGNORECASE),
    re.compile(r"\bvalues\s*\(", re.IGNORECASE),
]

_PAYLOAD_TOKENS = (
    "select", "union", "insert", "update", "delete", "drop", "where",
    "from", "order by", "group by", "having", "waitfor", "sleep(",
    "sleep ", "benchmark(", "xp_", "sp_", "load_file", "information_schema",
    "into outfile", "union all", "case when", "exec(", "execute(",
    "exec ", "exec\t", "exec('", "exec sp", "exec xp", "extractvalue",
    "updatexml", "make_set", "elt(", "concat(", "char(", "ascii(", "hex(",
    "' or", "\" or", " or 1", " and 1", "--", "/*", "||", "rlike",
    "[randnum", "[origvalue", "[randstr", "[inference", "[delimiter",
    " or true", " or 1=1", "1=1", "1=0", "0x77006100", "0x730065006c",
)


def is_sql_statement(text: str) -> bool:
    """Return True if text matches a strong SQL verb+anchor pattern."""
    if not text:
        return False
    return any(p.search(text) for p in _SQL_PATTERNS)


def is_sql_or_payload(text: str, *, max_len: int = 2000) -> bool:
    """Return True if text looks like SQL or a SQL injection payload.

    Tries both the raw text and its URL-decoded form. Rejects very long
    blobs (likely XML/HTML documentation) and text with no SQL-ish tokens.
    """
    if not text:
        return False
    if len(text) > max_len:
        return False
    if is_sql_statement(text):
        return True
    try:
        from urllib.parse import unquote
        decoded = unquote(text)
    except Exception:
        decoded = text
    low = (text + "\n" + decoded).lower()
    return any(tok in low for tok in _PAYLOAD_TOKENS)
