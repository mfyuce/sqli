"""
OWASP ModSecurity CRS SQLi detection (offline regex-only).

Extracts the core SQLi detection patterns from CRS rules 942100-942999.
Runs them as pure regex matching; no full WAF stack needed.
This measures detection accuracy without the performance overhead of full ModSecurity.

Rule source: https://github.com/coreruleset/coreruleset (Apache-2.0)
"""

import re
from typing import Optional

# Core CRS SQLi detection patterns (from rules 942100, 942120, 942130, 942140, etc.)
# These are the most impactful patterns, simplified for offline use.
CRS_PATTERNS = [
    # 942100 - SQL injection attack detected via libinjection (we handle separately)
    # 942110 - SQL injection attack: common injection testing detected
    r"(?i)(?:\b(?:select|union|insert|update|delete|drop|alter|create|exec|execute)\b.*\b(?:from|into|set|table|where|having|group|order)\b)",
    # 942120 - SQL injection attack: SQL operator detected
    r"(?i)(?:(?:\b(?:and|or)\b\s+\w+\s*[=<>!]+\s*\w+)|(?:\b(?:and|or)\b\s+\d+\s*=\s*\d+))",
    # 942130 - SQL injection: tautology detected
    r"(?i)(?:\b\w+\b\s*=\s*\b\w+\b\s*\bor\b|\b(?:1|true)\s*=\s*(?:1|true)\b|'\s*=\s*'|'\s*or\s*')",
    # 942140 - SQL injection: common DB names detected
    r"(?i)(?:\b(?:information_schema|sysobjects|syscolumns|sys\.objects|pg_catalog|pg_tables)\b)",
    # 942150 - SQL injection attack: SQL function name detected
    r"(?i)(?:\b(?:benchmark|sleep|waitfor|delay|char|nchar|varchar|concat|substring|ascii|hex|unhex|load_file|outfile|dumpfile)\b\s*\()",
    # 942160 - Detects blind sqli tests using sleep() or benchmark()
    r"(?i)(?:\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\b\s*\()",
    # 942170 - Detects SQL benchmark and sleep injection attempts
    r"(?i)(?:\b(?:benchmark|sleep)\s*\(\s*\d+)",
    # 942180 - Detects basic SQL authentication bypass
    r"(?i)(?:'\s*(?:--|#|/\*)|(?:--|#)\s*$|/\*.*?\*/)",
    # 942190 - Detects MSSQL code execution and info gathering
    r"(?i)(?:\b(?:xp_cmdshell|xp_regread|xp_regwrite|sp_executesql|sp_makewebtask|sp_oacreate)\b)",
    # 942200 - MySQL comment/space obfuscated injections
    r"(?i)(?:/\*!?\d*\s*\w+\s*\*/)",
    # 942210 - Detects chained SQL injection attempts
    r"(?i)(?:;\s*(?:drop|alter|create|truncate|rename|insert|update|delete|exec|execute)\b)",
    # 942220 - Integer overflow attack
    r"(?i)(?:(?:0x[0-9a-f]{8,})|(?:\d{10,}))",
    # 942230 - Detects conditional SQL injection attempts
    r"(?i)(?:\b(?:if|case)\b\s*\(.*\b(?:select|union)\b)",
    # 942240 - Detects MySQL charset switch and MSSQL DoS attempts
    r"(?i)(?:\bcharset\s*=|@@version\b|@@datadir\b|@@basedir\b)",
    # 942250 - HAVING/GROUP BY injection
    r"(?i)(?:\bhaving\b\s+\d+\s*[=<>]|\bgroup\s+by\b.+\bhaving\b)",
    # 942260 - SQL injection bypass via backtick
    r"(?i)(?:`\s*(?:or|and|union|select|insert|delete|update|drop|alter)\b)",
    # 942270 - UNION-based injection
    r"(?i)(?:\bunion\b\s+(?:all\s+)?select\b)",
    # 942280 - Detects Postgres pg_sleep, waitfor delay
    r"(?i)(?:\bpg_sleep\b\s*\(|\bwaitfor\b\s+\bdelay\b)",
    # 942300 - MySQL comment injection
    r"(?i)(?:#\s*$|--\s+.*$|/\*[\s\S]*?\*/)",
    # 942310 - Detects chained SQL injection attempts (2)
    r"(?i)(?:'\s*;\s*(?:drop|alter|create|insert|update|delete)\b)",
    # 942320 - MySQL/PostgreSQL stored procedure/function injection
    r"(?i)(?:\b(?:procedure|function)\s+\w+\s*\()",
    # 942330 - Classic SQL injection probing
    r"(?i)(?:'\s*(?:or|and)\s+['\d].*[=<>])",
    # 942340 - SQL authentication bypass (2)
    r"(?i)(?:(?:admin|root|administrator)\s*'?\s*(?:--|#|/\*))",
    # 942350 - MySQL UDF injection
    r"(?i)(?:\binto\s+(?:outfile|dumpfile)\b)",
    # 942360 - Concatenated basic SQL injection
    r"(?i)(?:\bconcat\s*\(.*(?:select|0x|char)\b)",
    # 942370 - Classic SQL injection probing (2)
    r"(?i)(?:'\s*(?:or|and|having|union|select)\s)",
    # Stacked queries
    r"(?i)(?:;\s*select\b|;\s*drop\b|;\s*insert\b|;\s*update\b|;\s*delete\b)",
]

# Pre-compile
_COMPILED = [re.compile(p) for p in CRS_PATTERNS]


class ModSecurityCRSDetector:
    """Offline OWASP CRS regex matching for SQLi detection."""

    def train(self, benign_sqls: list[str]):
        pass  # no training needed

    def detect(self, sql: str) -> bool:
        """Returns True if any CRS rule matches."""
        for pattern in _COMPILED:
            if pattern.search(sql):
                return True
        return False

    def detect_with_rule(self, sql: str) -> Optional[int]:
        """Returns the index of the first matching rule, or None."""
        for i, pattern in enumerate(_COMPILED):
            if pattern.search(sql):
                return i
        return None

    @property
    def name(self) -> str:
        return "OWASP CRS (regex)"

    @property
    def needs_training(self) -> bool:
        return False
