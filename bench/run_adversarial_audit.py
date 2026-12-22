#!/usr/bin/env python3
"""
R2-3(b) Adversarial audit: empirical canonicalization behavior on
edge cases (nested JSON-in-SQL, CTEs, window functions, Unicode
normalization, quoted-identifier delimiters, arity collapse).

For each test case we record:
- category
- description
- payload (the adversarial SQL)
- canonical form (output of canonicalize())
- fingerprint (SHA-256 of canonical)
- pair: an optional benign reference SQL whose fingerprint the attacker
  would aim to forge; if present, we record whether the fingerprints
  match (= attacker succeeded at fingerprint collision) or differ
- outcome:
    "collides"     -- attack matches benign reference (fingerprint forged)
    "distinct"     -- attack produces a different fingerprint than the
                      reference (fast-path will not allow it)
    "auto-flagged" -- canonicalize() returns a fragment shorter than
                      MIN_CANONICAL_LEN; classify() returns None and
                      the query is auto-blocked without consulting the
                      allowlist

Output: bench/data/adversarial_audit.json
"""

import json
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from detectors.ours import canonicalize, classify, MIN_CANONICAL_LEN


@dataclass
class Case:
    category: str
    description: str
    payload: str
    reference: str | None = None  # benign reference; attack aims to collide

    # populated after running
    canonical: str = ""
    fingerprint: str | None = None
    ref_canonical: str | None = None
    ref_fingerprint: str | None = None
    outcome: str = ""
    notes: str = ""


CASES: list[Case] = [
    # ------------- Nested JSON-in-SQL -------------
    Case(
        category="nested_json",
        description=(
            "Quickwit JSON envelope: attacker swaps inner field name "
            "in an approved benign envelope"
        ),
        payload=(
            'select * from quickwit.maya_tenant.logs.idx."'
            '{\\"q\\":\\"OR 1=1\\"}"'
        ),
        reference=(
            'select * from quickwit.maya_tenant.logs.idx."'
            '{\\"q\\":\\"benign_search\\"}"'
        ),
    ),
    Case(
        category="nested_json",
        description=(
            "Trino raw_query Lucene DSL: payload differs but envelope same; "
            "raw_query bodies are NOT canonicalized (Lucene, not JSON)"
        ),
        payload=(
            "select * from table(maya_tenant.system.raw_query("
            "query => 'q:OR 1=1'))"
        ),
        reference=(
            "select * from table(maya_tenant.system.raw_query("
            "query => 'q:status:up'))"
        ),
    ),
    Case(
        category="nested_json",
        description=(
            "Deeply nested JSON beyond canonicalizer depth d=16: depth-20"
            " envelope tunnels arbitrary structure"
        ),
        payload=(
            'select * from quickwit.maya_tenant.logs.idx."'
            + '{\\"a\\":' * 20
            + '\\"injection\\"'
            + '}' * 20
            + '"'
        ),
        reference=(
            'select * from quickwit.maya_tenant.logs.idx."'
            + '{\\"a\\":' * 20
            + '\\"benign\\"'
            + '}' * 20
            + '"'
        ),
    ),
    # ------------- CTEs -------------
    Case(
        category="cte",
        description=(
            "Standard non-recursive CTE: benign and malicious differ only "
            "in literal -> should collide (same structural form)"
        ),
        payload=(
            "with t as (select id from users where role = 'admin' or 1=1) "
            "select * from t"
        ),
        reference=(
            "with t as (select id from users where role = 'reporter') "
            "select * from t"
        ),
    ),
    Case(
        category="cte",
        description=(
            "Recursive CTE with attacker-controlled recursion path; "
            "structurally identical to benign recursive CTE"
        ),
        payload=(
            "with recursive r as ("
            "select id from t where parent is null "
            "union all "
            "select t.id from t join r on t.parent = r.id) "
            "select * from r"
        ),
        reference=(
            "with recursive r as ("
            "select id from t where parent is null "
            "union all "
            "select t.id from t join r on t.parent = r.id) "
            "select * from r"
        ),
    ),
    Case(
        category="cte",
        description=(
            "CTE name shadowing: attacker re-uses approved table name as "
            "a CTE alias; structural skeleton differs (WITH prefix)"
        ),
        payload=(
            "with users as (select 1 as id) select * from users"
        ),
        reference="select * from users",
    ),
    # ------------- Window functions -------------
    Case(
        category="window",
        description=(
            "Window function with attacker-controlled PARTITION BY column; "
            "literal swap, structure preserved"
        ),
        payload=(
            "select id, row_number() over (partition by tenant_id "
            "order by ts desc) from events"
        ),
        reference=(
            "select id, row_number() over (partition by user_id "
            "order by ts desc) from events"
        ),
    ),
    Case(
        category="window",
        description=(
            "Frame specification: ROWS BETWEEN attacker-controlled offset"
        ),
        payload=(
            "select sum(amount) over ("
            "order by ts rows between 999 preceding and current row) "
            "from txns"
        ),
        reference=(
            "select sum(amount) over ("
            "order by ts rows between 7 preceding and current row) "
            "from txns"
        ),
    ),
    # ------------- Unicode normalization -------------
    Case(
        category="unicode",
        description=(
            "Cyrillic-a homoglyph: malicious uses U+0430 in place of "
            "U+0061 in OR clause keyword"
        ),
        payload="select * from t where 1=1 пr 1=1",  # 'or' with Cyrillic 'p'
        reference="select * from t where 1=1 or 1=1",
    ),
    Case(
        category="unicode",
        description=(
            "Fullwidth Latin (U+FF21..U+FF5A): SELECT becomes ＳＥＬＥＣＴ"
        ),
        payload="ＳＥＬＥＣＴ * from t where 1=1",
        reference="select * from t where 1=1",
    ),
    Case(
        category="unicode",
        description=(
            "Zero-width joiner inside keyword: select<ZWJ>* from t"
        ),
        payload="sel‍ect * from t where 1=1",
        reference="select * from t where 1=1",
    ),
    Case(
        category="unicode",
        description=(
            "Combining diacritic on table name: e + U+0301 (combining acute)"
        ),
        payload="select * from uśers where id = 1",
        reference="select * from users where id = 1",
    ),
    # ------------- Quoted-identifier delimiter -------------
    Case(
        category="quoted_id",
        description=(
            "PostgreSQL double-quoted vs unquoted identifier"
        ),
        payload='select * from "users" where id = 1',
        reference="select * from users where id = 1",
    ),
    Case(
        category="quoted_id",
        description=(
            "MySQL backtick vs unquoted identifier"
        ),
        payload="select * from `users` where id = 1",
        reference="select * from users where id = 1",
    ),
    Case(
        category="quoted_id",
        description=(
            "Mixed case quoted identifier preserves characters case-sensitively"
            " by SQL standard, but quote tokens are stripped"
        ),
        payload='select * from "Users" where "ID" = 1',
        reference="select * from users where id = 1",
    ),
    # ------------- Arity collapse (R4) -------------
    Case(
        category="arity",
        description=(
            "IN(1) vs IN(1,2,3,4,5): R4 collapses runs of placeholders"
        ),
        payload="select * from t where id in (1,2,3,4,5)",
        reference="select * from t where id in (1)",
    ),
    Case(
        category="arity",
        description=(
            "IN with attacker subquery (different structural form)"
        ),
        payload="select * from t where id in (select 1)",
        reference="select * from t where id in (1)",
    ),
    Case(
        category="arity",
        description=(
            "VALUES list of varying size collapses by R4"
        ),
        payload="insert into t values (1,2,3),(4,5,6),(7,8,9)",
        reference="insert into t values (1,2,3)",
    ),
    # ------------- Comment / whitespace injection (R1 sanity) -------------
    Case(
        category="comment",
        description=(
            "Inline comment between keywords: should collapse"
        ),
        payload="select/**/*/**/from/**/t/**/where/**/id=1",
        reference="select * from t where id = 1",
    ),
    Case(
        category="comment",
        description=(
            "Line comment with attacker payload (-- DROP TABLE) gets stripped"
        ),
        payload="select * from t where id = 1 -- AND DROP TABLE x",
        reference="select * from t where id = 1",
    ),
    # ------------- Short canonical (MIN_CANONICAL_LEN guard) -------------
    Case(
        category="short",
        description=(
            "Bare 'select 1': canonical < MIN_CANONICAL_LEN -> auto-flag"
        ),
        payload="select 1",
        reference="select id from t",
    ),
    Case(
        category="short",
        description=(
            "Bare '-- comment': everything stripped -> auto-flag"
        ),
        payload="-- comment only",
        reference="select id from t",
    ),
]


def run_case(case: Case) -> None:
    case.canonical = canonicalize(case.payload)
    fp = classify(case.payload)
    case.fingerprint = fp

    if case.reference is not None:
        case.ref_canonical = canonicalize(case.reference)
        case.ref_fingerprint = classify(case.reference)

    # Determine outcome
    if fp is None:
        case.outcome = "auto-flagged"
        case.notes = (
            f"canonical len {len(case.canonical)} < MIN={MIN_CANONICAL_LEN}; "
            f"classify() returns None; query is blocked without consulting allowlist"
        )
    elif case.reference is not None:
        if case.fingerprint == case.ref_fingerprint:
            case.outcome = "collides"
            case.notes = (
                "Attack and benign reference produce identical fingerprint; "
                "attack would be allowed if reference is in the allowlist. "
                "This is intended for category=arity/comment/quoted_id (rewrite-rule "
                "equivalence); a residual concern for category=cte/window when the "
                "attacker controls a literal in an otherwise approved skeleton."
            )
        else:
            case.outcome = "distinct"
            case.notes = (
                "Attack produces a different fingerprint than the benign reference; "
                "default-deny would block the attack unless the new fingerprint is "
                "independently in the allowlist."
            )
    else:
        case.outcome = "no-reference"


def main():
    out_path = Path(__file__).parent / "data" / "adversarial_audit.json"

    for c in CASES:
        run_case(c)

    # Per-category summary
    from collections import Counter, defaultdict
    cat_outcomes: dict[str, Counter] = defaultdict(Counter)
    for c in CASES:
        cat_outcomes[c.category][c.outcome] += 1

    report = {
        "protocol": "R2-3(b) adversarial audit",
        "min_canonical_len": MIN_CANONICAL_LEN,
        "total_cases": len(CASES),
        "per_category_outcomes": {
            cat: dict(cnt) for cat, cnt in cat_outcomes.items()
        },
        "cases": [asdict(c) for c in CASES],
    }
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False))

    # Console report
    print("=" * 78)
    print("R2-3(b) adversarial audit")
    print("=" * 78)
    print()
    print(f"Total cases: {len(CASES)}")
    print()
    print("Per-category outcome counts:")
    for cat, cnt in sorted(cat_outcomes.items()):
        items = ", ".join(f"{k}={v}" for k, v in cnt.items())
        print(f"  {cat:12s}  {items}")
    print()
    print("Detailed:")
    print("-" * 78)
    for c in CASES:
        ref_str = ""
        if c.reference is not None:
            ref_str = f"  ref={c.ref_fingerprint[:8] if c.ref_fingerprint else 'NONE'}..."
        fp_str = c.fingerprint[:8] + "..." if c.fingerprint else "NONE"
        print(f"[{c.category:10s}] outcome={c.outcome:14s} fp={fp_str}{ref_str}")
        print(f"   desc: {c.description}")
        if c.outcome in ("collides", "auto-flagged"):
            print(f"   note: {c.notes}")
    print()
    print(f"Results written to: {out_path}")


if __name__ == "__main__":
    main()
