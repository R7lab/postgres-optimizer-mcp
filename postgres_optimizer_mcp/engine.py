"""Pure-stdlib offline PostgreSQL Schema, EXPLAIN JSON, Migration Lock & Concurrent Index Optimizer engine.

Zero external dependencies, zero API keys, zero network calls.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any

SEVERITY_WEIGHT: dict[str, int] = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SEVERITY_RANK: dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}

LOCK_RANK: dict[str, int] = {
    "NONE": 0,
    "ACCESS SHARE": 1,
    "ROW SHARE": 2,
    "ROW EXCLUSIVE": 3,
    "SHARE UPDATE EXCLUSIVE": 4,
    "SHARE": 5,
    "SHARE ROW EXCLUSIVE": 6,
    "EXCLUSIVE": 7,
    "ACCESS EXCLUSIVE": 8,
}

RULES: list[dict[str, str]] = [
    {"id": "PG-FK-001", "severity": "HIGH", "title": "Missing foreign-key index", "description": "Foreign key column(s) lack a matching leading-column index, unique constraint, or PK."},
    {"id": "PG-MIG-001", "severity": "HIGH", "title": "CREATE INDEX without CONCURRENTLY", "description": "Standard CREATE INDEX acquires a SHARE lock blocking writes on production tables."},
    {"id": "PG-MIG-002", "severity": "CRITICAL", "title": "Unsafe ADD COLUMN ... NOT NULL", "description": "Adding a NOT NULL column without a safe constant default risks lock/rewrite or immediate failure."},
    {"id": "PG-MIG-003", "severity": "HIGH", "title": "Destructive DROP COLUMN / ALTER TYPE", "description": "Direct DROP COLUMN or ALTER COLUMN TYPE requires expand-contract or causes table rewrites."},
    {"id": "PG-MIG-004", "severity": "MEDIUM", "title": "Direct SET NOT NULL lock", "description": "Use NOT VALID CHECK constraint -> VALIDATE -> SET NOT NULL to avoid long ACCESS EXCLUSIVE locks."},
    {"id": "PG-MIG-005", "severity": "HIGH", "title": "Unvalidated FK/CHECK constraint", "description": "ADD CONSTRAINT without NOT VALID scans the entire table while holding a blocking lock."},
    {"id": "PG-MIG-006", "severity": "CRITICAL", "title": "CONCURRENTLY inside transaction block", "description": "PostgreSQL forbids CREATE/DROP/REINDEX CONCURRENTLY inside BEGIN/COMMIT."},
    {"id": "PG-MIG-007", "severity": "HIGH", "title": "Blocking rename / rewrite / truncate", "description": "RENAME, VACUUM FULL, CLUSTER, REINDEX, or TRUNCATE blocks live traffic."},
    {"id": "PG-SQL-001", "severity": "MEDIUM", "title": "SELECT * wildcard projection", "description": "Fetches unnecessary columns, breaks index-only scans, and inflates network/buffer I/O."},
    {"id": "PG-SQL-002", "severity": "MEDIUM", "title": "Leading wildcard LIKE/ILIKE '%...'", "description": "Defeats B-tree indexes; consider pg_trgm GIN index or full-text tsvector search."},
    {"id": "PG-SQL-003", "severity": "HIGH", "title": "Unbounded UPDATE / DELETE without WHERE", "description": "Mutates or deletes every row in the target table."},
    {"id": "PG-SCH-001", "severity": "LOW", "title": "Schema hygiene anti-pattern", "description": "Flags SERIAL vs IDENTITY, naive TIMESTAMP without tz, FLOAT money cols, or missing PRIMARY KEY."},
    {"id": "PG-PLN-001", "severity": "HIGH", "title": "Large Sequential Scan", "description": "Seq Scan reads >= threshold rows (default 5,000); evaluate a selective B-tree or partial index."},
    {"id": "PG-PLN-002", "severity": "HIGH", "title": "Sort spilled to disk", "description": "External merge/sort exceeded work_mem; add matching ORDER BY index or tune work_mem per session."},
    {"id": "PG-PLN-003", "severity": "HIGH", "title": "Planner row-estimate drift >= 10x", "description": "Actual vs planned rows diverged >= 10x (critical on Nested Loop); run ANALYZE / CREATE STATISTICS."},
    {"id": "PG-PLN-004", "severity": "MEDIUM", "title": "Multi-batch Hash spill", "description": "Hash node used >1 batch, spilling intermediate buckets to temp files."},
    {"id": "PG-PLN-005", "severity": "MEDIUM", "title": "Temp blocks written / low buffer hit rate", "description": "Disk temp I/O detected or shared buffer hit ratio fell below 90%."},
    {"id": "PG-PLN-006", "severity": "MEDIUM", "title": "High filter discard ratio", "description": "Filter removed >5x returned rows (>=1,000 rows); strong candidate for a composite/partial index."},
    {"id": "PG-PLN-007", "severity": "MEDIUM", "title": "Dominant slow plan node", "description": "Single node consumed >= 30% of total query execution time (>= 50 ms total)."},
]

VOLATILE_DEFAULT_RE = re.compile(
    r"\b(now\s*\(\)|current_timestamp|clock_timestamp\s*\(\)|random\s*\(\)|uuid_generate_v4\s*\(\)|gen_random_uuid\s*\(\))",
    re.IGNORECASE,
)
MONEY_COL_RE = re.compile(r"(price|amount|balance|total|fee|cost|salary|revenue|subtotal|tax)$", re.IGNORECASE)
DOLLAR_TAG_RE = re.compile(r"\$[a-zA-Z_][a-zA-Z0-9_]*\$|\$\$")


@dataclass
class Finding:
    rule_id: str
    severity: str
    source: str
    target: str
    message: str
    suggestion: str = ""
    sql_patch: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "source": self.source,
            "target": self.target,
            "message": self.message,
            "suggestion": self.suggestion,
        }
        if self.sql_patch:
            d["sql_patch"] = self.sql_patch
        return d


def _strip_sql_comments(sql: str) -> str:
    """Preserve single-quoted and dollar-quoted literals while stripping -- and /* */ comments."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'" and j + 1 < n and sql[j + 1] == "'":
                    j += 2
                elif sql[j] == "'":
                    j += 1
                    break
                else:
                    j += 1
            out.append(sql[i:j])
            i = j
        elif ch == "$":
            m = DOLLAR_TAG_RE.match(sql, i)
            if m:
                tag = m.group(0)
                end = sql.find(tag, m.end())
                if end != -1:
                    out.append(sql[i : end + len(tag)])
                    i = end + len(tag)
                    continue
            out.append(ch)
            i += 1
        elif ch == "-" and i + 1 < n and sql[i + 1] == "-":
            j = sql.find("\n", i)
            i = n if j == -1 else j
        elif ch == "/" and i + 1 < n and sql[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if sql[j] == "/" and j + 1 < n and sql[j + 1] == "*":
                    depth += 1
                    j += 2
                elif sql[j] == "*" and j + 1 < n and sql[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append(" ")
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _split_statements(sql: str) -> list[str]:
    stmts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(sql)
    in_sq = False
    dollar_tag: str | None = None
    while i < n:
        ch = sql[i]
        if dollar_tag is not None:
            if sql.startswith(dollar_tag, i):
                buf.append(dollar_tag)
                i += len(dollar_tag)
                dollar_tag = None
            else:
                buf.append(ch)
                i += 1
        elif in_sq:
            if ch == "'" and i + 1 < n and sql[i + 1] == "'":
                buf.append("''")
                i += 2
            else:
                if ch == "'":
                    in_sq = False
                buf.append(ch)
                i += 1
        elif ch == "'":
            in_sq = True
            buf.append(ch)
            i += 1
        elif ch == "$":
            m = DOLLAR_TAG_RE.match(sql, i)
            if m and sql.find(m.group(0), m.end()) != -1:
                dollar_tag = m.group(0)
                buf.append(dollar_tag)
                i = m.end()
            else:
                buf.append(ch)
                i += 1
        elif ch == ";":
            s = "".join(buf).strip()
            if s:
                stmts.append(s)
            buf = []
            i += 1
        else:
            buf.append(ch)
            i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_sq = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'" and i + 1 < n and text[i + 1] == "'":
                buf.append("''")
                i += 2
                continue
            if ch == "'":
                in_sq = False
            buf.append(ch)
            i += 1
            continue
        if ch == "'":
            in_sq = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            p = "".join(buf).strip()
            if p:
                parts.append(p)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int] | None:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return None
    depth = 0
    in_sq = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'" and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_sq = False
        else:
            if ch == "'":
                in_sq = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : i], i + 1
        i += 1
    return None


def _clean_ident(raw: str) -> str:
    s = raw.strip().strip('"').lower()
    if "." in s:
        s = s.split(".")[-1].strip('"')
    return s


def _normalize_col_list(raw: str) -> tuple[str, ...]:
    cols: list[str] = []
    for part in _split_top_level_commas(raw):
        p = part.strip()
        tok = re.split(r"\s+", p)[0].strip('"').lower()
        if tok:
            cols.append(tok)
    return tuple(cols)


def _has_leading_index(table: str, fk_cols: tuple[str, ...], indexes: dict[str, list[tuple[str, ...]]]) -> bool:
    for idx_cols in indexes.get(table, []):
        if len(idx_cols) >= len(fk_cols) and idx_cols[: len(fk_cols)] == fk_cols:
            return True
    return False


def _idx_name(table: str, cols: tuple[str, ...]) -> str:
    clean_tbl = re.sub(r"[^a-z0-9_]", "", table.lower())
    clean_cols = [re.sub(r"[^a-z0-9_]", "", c.lower()) for c in cols if c]
    raw = f"idx_{clean_tbl}_{'_'.join(clean_cols)}" if clean_cols else f"idx_{clean_tbl}"
    return raw[:63]


def _build_report(
    mode: str,
    source_name: str,
    findings: list[Finding],
    patches: list[str],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHT.get(f.severity, 2)
    score = max(0, 100 - penalty)
    if score >= 90 and counts["CRITICAL"] == 0:
        grade = "A"
    elif score >= 80 and counts["CRITICAL"] == 0:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    verdict = "BLOCK" if counts["CRITICAL"] > 0 else ("WARN" if (counts["HIGH"] > 0 or score < 80) else "PASS")
    dedup_patches = list(dict.fromkeys(patches))
    return {
        "mode": mode,
        "source": source_name,
        "score": score,
        "grade": grade,
        "verdict": verdict,
        "severity_counts": counts,
        "total_findings": len(findings),
        "metrics": metrics,
        "sql_patches": dedup_patches,
        "findings": [f.to_dict() for f in findings],
    }


def _audit_alter_action(
    tbl: str,
    action: str,
    source_name: str,
    findings: list[Finding],
    foreign_keys: list[tuple[str, tuple[str, ...], str]],
) -> None:
    act = action.strip()
    m_afk = re.match(
        r"^ADD\s+(?:CONSTRAINT\s+\S+\s+)?FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+([a-zA-Z0-9_.\"]+)",
        act,
        re.IGNORECASE,
    )
    if m_afk:
        foreign_keys.append((tbl, _normalize_col_list(m_afk.group(1)), _clean_ident(m_afk.group(2))))
        if not re.search(r"\bNOT\s+VALID\b", act, re.IGNORECASE):
            findings.append(
                Finding(
                    "PG-MIG-005",
                    "HIGH",
                    source_name,
                    tbl,
                    "ADD CONSTRAINT FOREIGN KEY without NOT VALID validates all rows under SHARE ROW EXCLUSIVE lock.",
                    "Add with `NOT VALID` first, then run `ALTER TABLE ... VALIDATE CONSTRAINT ...` online.",
                )
            )
        return

    if re.match(r"^ADD\s+(?:CONSTRAINT\s+\S+\s+)?CHECK\s*\(", act, re.IGNORECASE):
        if not re.search(r"\bNOT\s+VALID\b", act, re.IGNORECASE):
            findings.append(
                Finding(
                    "PG-MIG-005",
                    "HIGH",
                    source_name,
                    tbl,
                    "ADD CONSTRAINT CHECK without NOT VALID scans the table under ACCESS EXCLUSIVE lock.",
                    "Add with `NOT VALID`, then execute `VALIDATE CONSTRAINT` in a follow-up step.",
                )
            )
        return

    m_add = re.match(
        r"^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_\"]+)\s+(.*)$",
        act,
        re.IGNORECASE,
    )
    if m_add:
        col = _clean_ident(m_add.group(1))
        col_def = m_add.group(2)
        if col not in {"constraint", "primary", "unique", "foreign", "check"}:
            if re.search(r"\bNOT\s+NULL\b", col_def, re.IGNORECASE):
                has_default = bool(re.search(r"\bDEFAULT\b", col_def, re.IGNORECASE))
                if not has_default:
                    findings.append(
                        Finding(
                            "PG-MIG-002",
                            "CRITICAL",
                            source_name,
                            f"{tbl}.{col}",
                            "ADD COLUMN ... NOT NULL without DEFAULT fails on non-empty tables and locks.",
                            "Add nullable first, backfill in batches, add CHECK (...) NOT VALID, validate, then SET NOT NULL.",
                        )
                    )
                elif VOLATILE_DEFAULT_RE.search(col_def):
                    findings.append(
                        Finding(
                            "PG-MIG-002",
                            "HIGH",
                            source_name,
                            f"{tbl}.{col}",
                            "ADD COLUMN ... NOT NULL with volatile DEFAULT triggers a full table rewrite.",
                            "Add column nullable, backfill in batches, or use a constant default (PG 11+ metadata-only).",
                        )
                    )
            return

    m_drop = re.match(r"^DROP\s+COLUMN\s+(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_\"]+)", act, re.IGNORECASE)
    if m_drop:
        col = _clean_ident(m_drop.group(1))
        findings.append(
            Finding(
                "PG-MIG-003",
                "HIGH",
                source_name,
                f"{tbl}.{col}",
                "Direct DROP COLUMN breaks older running app replicas (use expand-contract).",
                "Stop reading/writing the column in app code first, deploy, then drop in a subsequent migration.",
            )
        )
        return

    m_type = re.match(
        r"^ALTER\s+(?:COLUMN\s+)?([a-zA-Z0-9_\"]+)\s+(?:SET\s+DATA\s+)?TYPE\s+([a-zA-Z0-9_ ()]+)",
        act,
        re.IGNORECASE,
    )
    if m_type:
        col = _clean_ident(m_type.group(1))
        findings.append(
            Finding(
                "PG-MIG-003",
                "HIGH",
                source_name,
                f"{tbl}.{col}",
                f"ALTER COLUMN TYPE ({m_type.group(2).strip()}) can rewrite the entire table under ACCESS EXCLUSIVE lock.",
                "Use expand-contract (new column, dual-write, backfill, swap) for large tables.",
            )
        )
        return

    m_snn = re.match(r"^ALTER\s+(?:COLUMN\s+)?([a-zA-Z0-9_\"]+)\s+SET\s+NOT\s+NULL\b", act, re.IGNORECASE)
    if m_snn:
        col = _clean_ident(m_snn.group(1))
        findings.append(
            Finding(
                "PG-MIG-004",
                "MEDIUM",
                source_name,
                f"{tbl}.{col}",
                "Direct SET NOT NULL scans the table under ACCESS EXCLUSIVE lock.",
                f"Add `CHECK ({col} IS NOT NULL) NOT VALID`, run `VALIDATE CONSTRAINT`, then `SET NOT NULL` (PG 12+).",
            )
        )
        return

    if re.match(r"^RENAME\s+(?:COLUMN\s+|CONSTRAINT\s+|TO\s+)", act, re.IGNORECASE):
        findings.append(
            Finding(
                "PG-MIG-007",
                "HIGH",
                source_name,
                tbl,
                "RENAME acquires ACCESS EXCLUSIVE lock and breaks in-flight app queries.",
                "Use expand-contract: add new name, dual-write, switch reads, then drop old column.",
            )
        )


def audit_schema_text(sql_text: str, source_name: str = "schema.sql") -> dict[str, Any]:
    cleaned = _strip_sql_comments(sql_text)
    stmts = _split_statements(cleaned)
    findings: list[Finding] = []
    patches: list[str] = []

    tables_pk: dict[str, bool] = {}
    foreign_keys: list[tuple[str, tuple[str, ...], str]] = []
    indexes: dict[str, list[tuple[str, ...]]] = {}
    in_tx = False

    for stmt in stmts:
        flat = re.sub(r"\s+", " ", stmt).strip()
        upper_head = flat.upper()

        if re.match(r"^(?:BEGIN|START\s+TRANSACTION)\b", upper_head):
            in_tx = True
            continue
        if re.match(r"^(?:COMMIT|END|ROLLBACK|ABORT)\b", upper_head):
            in_tx = False
            continue

        # 1) CREATE TABLE (balanced parens so PARTITION BY / WITH (...) don't confuse body)
        m_tbl = re.match(
            r"^CREATE\s+(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_.\"]+)\s*\(",
            flat,
            re.IGNORECASE,
        )
        if m_tbl:
            tbl = _clean_ident(m_tbl.group(1))
            extracted = _extract_balanced_parens(flat, m_tbl.end() - 1)
            if extracted is None:
                continue
            body, _ = extracted
            tables_pk.setdefault(tbl, False)
            indexes.setdefault(tbl, [])
            for item in _split_top_level_commas(body):
                item_s = item.strip()
                m_pk = re.match(r"^(?:CONSTRAINT\s+\S+\s+)?PRIMARY\s+KEY\s*\(([^)]+)\)", item_s, re.IGNORECASE)
                if m_pk:
                    tables_pk[tbl] = True
                    indexes[tbl].append(_normalize_col_list(m_pk.group(1)))
                    continue
                m_uq = re.match(r"^(?:CONSTRAINT\s+\S+\s+)?UNIQUE\s*\(([^)]+)\)", item_s, re.IGNORECASE)
                if m_uq:
                    indexes[tbl].append(_normalize_col_list(m_uq.group(1)))
                    continue
                m_fk = re.match(
                    r"^(?:CONSTRAINT\s+\S+\s+)?FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+([a-zA-Z0-9_.\"]+)",
                    item_s,
                    re.IGNORECASE,
                )
                if m_fk:
                    fk_cols = _normalize_col_list(m_fk.group(1))
                    foreign_keys.append((tbl, fk_cols, _clean_ident(m_fk.group(2))))
                    continue

                m_col = re.match(r'^("?[a-zA-Z_][a-zA-Z0-9_]*"?)\s+([a-zA-Z0-9_ ()]+?)(?:\s+(.*))?$', item_s)
                if not m_col:
                    continue
                col_name = _clean_ident(m_col.group(1))
                col_rest = item_s[len(m_col.group(1)) :].strip()
                if col_name in {"check", "constraint", "exclude", "like"}:
                    continue

                if re.search(r"\bPRIMARY\s+KEY\b", col_rest, re.IGNORECASE):
                    tables_pk[tbl] = True
                    indexes[tbl].append((col_name,))
                if re.search(r"\bUNIQUE\b", col_rest, re.IGNORECASE):
                    indexes[tbl].append((col_name,))
                m_ref = re.search(r"\bREFERENCES\s+([a-zA-Z0-9_.\"]+)", col_rest, re.IGNORECASE)
                if m_ref:
                    foreign_keys.append((tbl, (col_name,), _clean_ident(m_ref.group(1))))

                if re.search(r"^\s*(?:SMALL)?SERIAL\b|\bBIGSERIAL\b", col_rest, re.IGNORECASE):
                    findings.append(
                        Finding(
                            "PG-SCH-001",
                            "LOW",
                            source_name,
                            f"{tbl}.{col_name}",
                            "Uses legacy SERIAL/BIGSERIAL instead of SQL-standard IDENTITY.",
                            "Prefer `BIGINT GENERATED BY DEFAULT AS IDENTITY` for cleaner privileges and schema portability.",
                        )
                    )
                if re.search(
                    r"\bTIMESTAMP\b(?!\s*(?:\(\d+\))?\s+WITH\s+TIME\s+ZONE)", col_rest, re.IGNORECASE
                ) and not re.search(r"\bTIMESTAMPTZ\b", col_rest, re.IGNORECASE):
                    findings.append(
                        Finding(
                            "PG-SCH-001",
                            "LOW",
                            source_name,
                            f"{tbl}.{col_name}",
                            "Uses TIMESTAMP without time zone.",
                            "Prefer `TIMESTAMPTZ` to prevent DST/timezone drift across regions.",
                        )
                    )
                if (
                    re.search(r"\b(FLOAT|FLOAT4|FLOAT8|DOUBLE\s+PRECISION|REAL)\b", col_rest, re.IGNORECASE)
                    and MONEY_COL_RE.search(col_name)
                ):
                    findings.append(
                        Finding(
                            "PG-SCH-001",
                            "MEDIUM",
                            source_name,
                            f"{tbl}.{col_name}",
                            "Monetary-looking column uses binary floating point (rounding errors).",
                            "Use `NUMERIC(14, 2)` or integer minor units (`BIGINT` cents).",
                        )
                    )
            continue

        # 2) CREATE [UNIQUE] INDEX
        m_idx = re.match(
            r"^CREATE\s+(UNIQUE\s+)?INDEX\s+(CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:([a-zA-Z0-9_.\"]+)\s+)?ON\s+(?:ONLY\s+)?([a-zA-Z0-9_.\"]+)(?:\s+USING\s+\w+)?\s*\(([^)]+)\)",
            flat,
            re.IGNORECASE,
        )
        if m_idx:
            concurrent = bool(m_idx.group(2))
            idx_n = _clean_ident(m_idx.group(3) or "unnamed_idx")
            tbl = _clean_ident(m_idx.group(4))
            cols = _normalize_col_list(m_idx.group(5))
            indexes.setdefault(tbl, []).append(cols)
            if concurrent and in_tx:
                findings.append(
                    Finding(
                        "PG-MIG-006",
                        "CRITICAL",
                        source_name,
                        f"{tbl} ({idx_n})",
                        "CREATE INDEX CONCURRENTLY cannot run inside a BEGIN/COMMIT transaction block.",
                        "Run this statement outside any transaction block (e.g., autocommit mode).",
                    )
                )
            elif not concurrent:
                uniq = "UNIQUE " if m_idx.group(1) else ""
                patch = f"CREATE {uniq}INDEX CONCURRENTLY IF NOT EXISTS {idx_n} ON {tbl} ({', '.join(cols)});"
                patches.append(patch)
                findings.append(
                    Finding(
                        "PG-MIG-001",
                        "HIGH",
                        source_name,
                        f"{tbl} ({idx_n})",
                        "CREATE INDEX omits CONCURRENTLY (takes SHARE lock blocking writes).",
                        "Run outside a transaction block using CREATE INDEX CONCURRENTLY.",
                        sql_patch=patch,
                    )
                )
            continue

        # 3) ALTER TABLE checks (supports multiple comma-separated actions)
        m_alt = re.match(
            r"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_.\"]+)\s+(.*)$",
            flat,
            re.IGNORECASE,
        )
        if m_alt:
            tbl = _clean_ident(m_alt.group(1))
            for action in _split_top_level_commas(m_alt.group(2)):
                _audit_alter_action(tbl, action, source_name, findings, foreign_keys)
            continue

        # 4) DROP TABLE
        m_dt = re.match(r"^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_.\"]+)", flat, re.IGNORECASE)
        if m_dt:
            findings.append(
                Finding(
                    "PG-MIG-003",
                    "HIGH",
                    source_name,
                    _clean_ident(m_dt.group(1)),
                    "Direct DROP TABLE is irreversible and breaks live references immediately.",
                    "Verify zero active queries/dependencies and archive/rename before dropping.",
                )
            )
            continue

        # 5) SELECT * and leading wildcard LIKE/ILIKE
        if re.search(r"\bSELECT\b", flat, re.IGNORECASE):
            if re.search(
                r"\bSELECT\s+(?:DISTINCT\s+)?(?:[a-zA-Z0-9_]+\.)?\*(?!\s*\))",
                flat,
                re.IGNORECASE,
            ) and not re.search(r"\bEXISTS\s*\(\s*SELECT\s+\*", flat, re.IGNORECASE):
                findings.append(
                    Finding(
                        "PG-SQL-001",
                        "MEDIUM",
                        source_name,
                        flat[:48] + ("..." if len(flat) > 48 else ""),
                        "Uses SELECT * wildcard projection.",
                        "List explicit columns to reduce I/O and unlock index-only scans.",
                    )
                )
            if re.search(r"\bI?LIKE\s+'%[^']*'", flat, re.IGNORECASE):
                findings.append(
                    Finding(
                        "PG-SQL-002",
                        "MEDIUM",
                        source_name,
                        flat[:48] + ("..." if len(flat) > 48 else ""),
                        "Leading wildcard LIKE/ILIKE '%...' cannot use a standard B-tree index.",
                        "Consider pg_trgm GIN index (`USING gin (col gin_trgm_ops)`) or full-text search.",
                    )
                )

        # 6) Unbounded UPDATE / DELETE
        if re.match(r"^DELETE\s+FROM\s+", flat, re.IGNORECASE) and not re.search(r"\bWHERE\b", flat, re.IGNORECASE):
            findings.append(
                Finding(
                    "PG-SQL-003",
                    "HIGH",
                    source_name,
                    flat[:48],
                    "DELETE statement has no WHERE clause (wipes entire table).",
                    "Add an explicit WHERE filter or use TRUNCATE intentionally.",
                )
            )
        elif re.match(r"^UPDATE\s+", flat, re.IGNORECASE) and not re.search(r"\bWHERE\b", flat, re.IGNORECASE):
            findings.append(
                Finding(
                    "PG-SQL-003",
                    "HIGH",
                    source_name,
                    flat[:48],
                    "UPDATE statement has no WHERE clause (mutates every row).",
                    "Add an explicit WHERE predicate or batch updates.",
                )
            )

    for tbl, has_pk in tables_pk.items():
        if not has_pk:
            findings.append(
                Finding(
                    "PG-SCH-001",
                    "MEDIUM",
                    source_name,
                    tbl,
                    f"Table '{tbl}' does not declare a PRIMARY KEY.",
                    "Add an explicit PRIMARY KEY for logical replication, ORM safety, and row identity.",
                )
            )

    seen_fk_patches: set[tuple[str, tuple[str, ...]]] = set()
    for tbl, fk_cols, ref_tbl in foreign_keys:
        if not _has_leading_index(tbl, fk_cols, indexes):
            key = (tbl, fk_cols)
            if key in seen_fk_patches:
                continue
            seen_fk_patches.add(key)
            iname = _idx_name(tbl, fk_cols)
            patch = f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {iname} ON {tbl} ({', '.join(fk_cols)});"
            patches.append(patch)
            findings.append(
                Finding(
                    "PG-FK-001",
                    "HIGH",
                    source_name,
                    f"{tbl}({', '.join(fk_cols)}) -> {ref_tbl}",
                    f"Foreign key column(s) ({', '.join(fk_cols)}) on '{tbl}' have no leading index.",
                    f"Create index `{iname}` to avoid full scans on JOINs and parent DELETE/UPDATE cascades.",
                    sql_patch=patch,
                )
            )

    return _build_report(
        "schema",
        source_name,
        findings,
        patches,
        {
            "tables_analyzed": len(tables_pk),
            "foreign_keys_checked": len(foreign_keys),
            "indexes_seen": sum(len(v) for v in indexes.values()),
        },
    )


def _extract_filter_columns(expr: str) -> list[str]:
    if not expr:
        return []
    cols: list[str] = []
    for m in re.finditer(
        r"(?:\b[a-zA-Z_][a-zA-Z0-9_]*\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|!=|<>|<=|>=|<|>|\bIN\b|\bIS\b)",
        expr,
        re.IGNORECASE,
    ):
        c = m.group(1).lower()
        if c not in {"and", "or", "not", "null", "true", "false", "any"} and c not in cols:
            cols.append(c)
    return cols[:3]


def _walk_plan(
    node: dict[str, Any],
    total_exec_ms: float,
    seq_scan_rows: int,
    drift_factor: float,
    source_name: str,
    findings: list[Finding],
    patches: list[str],
    totals: dict[str, float],
    depth: int = 0,
) -> None:
    ntype = str(node.get("Node Type", "Unknown"))
    rel = str(node.get("Relation Name") or node.get("Alias") or "")
    label = f"{ntype} ({rel})" if rel else ntype
    plan_rows = float(node.get("Plan Rows") or 0)
    actual_rows = float(node.get("Actual Rows") or 0)
    loops = max(float(node.get("Actual Loops") or 1), 1.0)
    eff_actual = actual_rows * loops if loops > 1 else actual_rows
    filt = str(node.get("Filter") or "")
    removed = float(node.get("Rows Removed by Filter") or 0) * loops
    actual_total_ms = float(node.get("Actual Total Time") or 0) * loops

    shared_hit = float(node.get("Shared Hit Blocks") or 0)
    shared_read = float(node.get("Shared Read Blocks") or 0)
    temp_written = float(node.get("Temp Written Blocks") or 0)
    totals["shared_hit"] = max(totals["shared_hit"], shared_hit)
    totals["shared_read"] = max(totals["shared_read"], shared_read)
    totals["temp_written"] += temp_written
    totals["nodes"] += 1

    # 1) Large Seq Scan
    if ntype == "Seq Scan" and max(actual_rows, plan_rows) >= seq_scan_rows:
        fcols = _extract_filter_columns(filt)
        sql_patch = ""
        if rel and fcols:
            iname = _idx_name(rel, tuple(fcols))
            sql_patch = f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {iname} ON {rel} ({', '.join(fcols)});"
            if sql_patch not in patches:
                patches.append(sql_patch)
        findings.append(
            Finding(
                "PG-PLN-001",
                "HIGH" if max(actual_rows, plan_rows) >= seq_scan_rows * 2 else "MEDIUM",
                source_name,
                label,
                f"Seq Scan on '{rel or 'relation'}' processed {int(actual_rows):,} actual rows (plan {int(plan_rows):,})."
                + (f" Filter: {filt}" if filt else ""),
                "Add a selective composite or partial index covering the filter predicate."
                if fcols
                else "Evaluate selective filtering or partitioning.",
                sql_patch=sql_patch,
            )
        )

    # 2) Sort disk spill
    sort_method = str(node.get("Sort Method") or "")
    if ntype == "Sort" and "external" in sort_method.lower():
        space_kb = int(node.get("Sort Space Used") or 0)
        sort_key = node.get("Sort Key") or []
        findings.append(
            Finding(
                "PG-PLN-002",
                "HIGH",
                source_name,
                label,
                f"Sort spilled to disk ({sort_method}, {space_kb:,} kB) on key {sort_key}.",
                "Add a composite index matching the ORDER BY key or raise session work_mem carefully.",
            )
        )

    # 3) Planner row-estimate drift >= drift_factor
    if max(actual_rows, plan_rows) >= 50:
        if plan_rows > 0 and actual_rows > 0:
            ratio = max(actual_rows / plan_rows, plan_rows / actual_rows)
        else:
            ratio = max(actual_rows, plan_rows)
        if ratio >= drift_factor:
            is_nl = "Nested Loop" in ntype
            sev = "HIGH" if (is_nl or ratio >= drift_factor * 2) else "MEDIUM"
            patch = f"ANALYZE {rel};" if rel else ""
            if patch and patch not in patches:
                patches.append(patch)
            findings.append(
                Finding(
                    "PG-PLN-003",
                    sev,
                    source_name,
                    label,
                    f"Planner row-estimate drift {ratio:.1f}x (planned {int(plan_rows):,} vs actual {int(actual_rows):,}, loops={int(loops)}).",
                    "Run ANALYZE and consider CREATE STATISTICS (dependencies/ndistinct) for correlated columns."
                    + (" Nested Loop amplification risks O(N*M) latency spikes." if is_nl else ""),
                    sql_patch=patch,
                )
            )

    # 4) Multi-batch Hash spill
    hash_batches = int(node.get("Hash Batches") or 1)
    if hash_batches > 1:
        findings.append(
            Finding(
                "PG-PLN-004",
                "MEDIUM",
                source_name,
                label,
                f"Hash spilled across {hash_batches} batches (peak memory {node.get('Peak Memory Usage', 0)} kB).",
                "Increase session work_mem or tighten upstream join filters to fit hash table in RAM.",
            )
        )

    # 5) High Filter discard ratio
    if removed >= 1000 and removed > max(eff_actual, 1.0) * 5:
        fcols = _extract_filter_columns(filt)
        sql_patch = ""
        if rel and fcols:
            iname = _idx_name(rel, tuple(fcols))
            sql_patch = f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {iname} ON {rel} ({', '.join(fcols)});"
            if sql_patch not in patches:
                patches.append(sql_patch)
        findings.append(
            Finding(
                "PG-PLN-006",
                "MEDIUM",
                source_name,
                label,
                f"Filter discarded {int(removed):,} rows to return {int(eff_actual):,} ({filt}).",
                "Create a composite or partial index so discarded rows are never scanned.",
                sql_patch=sql_patch,
            )
        )

    # 6) Temp blocks written at node level
    if temp_written > 0:
        findings.append(
            Finding(
                "PG-PLN-005",
                "MEDIUM",
                source_name,
                label,
                f"Node wrote {int(temp_written):,} temp blocks (~{int(temp_written * 8):,} kB) to disk.",
                "Eliminate disk spill via index-supported ordering/grouping or scoped work_mem tuning.",
            )
        )

    # 7) Dominant slow leaf node
    if depth > 0 and total_exec_ms >= 50 and actual_total_ms >= total_exec_ms * 0.30 and not node.get("Plans"):
        pct = round(100.0 * actual_total_ms / max(total_exec_ms, 0.001), 1)
        findings.append(
            Finding(
                "PG-PLN-007",
                "HIGH" if pct >= 60 else "MEDIUM",
                source_name,
                label,
                f"Leaf node took {actual_total_ms:.1f} ms ({pct}% of total {total_exec_ms:.1f} ms).",
                "Prioritize indexing or rewriting predicates on this node first.",
            )
        )

    for child in node.get("Plans") or []:
        if isinstance(child, dict):
            _walk_plan(
                child,
                total_exec_ms,
                seq_scan_rows,
                drift_factor,
                source_name,
                findings,
                patches,
                totals,
                depth + 1,
            )


def audit_plan_text(
    raw_json: str | dict[str, Any] | list[Any],
    source_name: str = "plan.json",
    seq_scan_rows: int = 5000,
    drift_factor: float = 10.0,
) -> dict[str, Any]:
    if isinstance(raw_json, str):
        try:
            parsed = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid EXPLAIN JSON: {exc}") from exc
    else:
        parsed = raw_json

    if isinstance(parsed, list):
        if not parsed:
            raise ValueError("EXPLAIN JSON array is empty.")
        root = parsed[0]
    elif isinstance(parsed, dict):
        root = parsed
    else:
        raise ValueError("EXPLAIN JSON must be an object or single-element array.")

    if not isinstance(root, dict) or not isinstance(root.get("Plan"), dict):
        raise ValueError("Missing 'Plan' object in EXPLAIN JSON.")

    plan = root["Plan"]
    exec_ms = float(root.get("Execution Time") or plan.get("Actual Total Time") or 0.0)
    plan_ms = float(root.get("Planning Time") or 0.0)
    findings: list[Finding] = []
    patches: list[str] = []
    totals = {"shared_hit": 0.0, "shared_read": 0.0, "temp_written": 0.0, "nodes": 0.0}

    _walk_plan(plan, exec_ms, seq_scan_rows, drift_factor, source_name, findings, patches, totals, depth=0)

    root_hit = float(plan.get("Shared Hit Blocks") or totals["shared_hit"])
    root_read = float(plan.get("Shared Read Blocks") or totals["shared_read"])
    total_buf = root_hit + root_read
    hit_ratio = round(100.0 * root_hit / total_buf, 1) if total_buf > 0 else 100.0
    if total_buf >= 100 and hit_ratio < 90.0:
        findings.append(
            Finding(
                "PG-PLN-005",
                "MEDIUM",
                source_name,
                "Root Buffers",
                f"Low shared buffer cache hit ratio: {hit_ratio}% ({int(root_hit):,} hit / {int(root_read):,} read blocks).",
                "Reduce working set via narrower indexes/projections or tune shared_buffers/effective_cache_size.",
            )
        )

    return _build_report(
        "explain",
        source_name,
        findings,
        patches,
        {
            "planning_time_ms": round(plan_ms, 2),
            "execution_time_ms": round(exec_ms, 2),
            "nodes_inspected": int(totals["nodes"]),
            "shared_hit_blocks": int(root_hit),
            "shared_read_blocks": int(root_read),
            "buffer_hit_ratio_pct": hit_ratio,
            "temp_written_blocks": int(totals["temp_written"]),
        },
    )


def generate_concurrent_indexes(
    sql: str | None = None,
    explain_json: str | dict[str, Any] | list[Any] | None = None,
    seq_scan_rows: int = 5000,
    drift_factor: float = 10.0,
    include_analyze: bool = True,
    include_timeouts: bool = True,
) -> dict[str, Any]:
    if not (sql and sql.strip()) and explain_json is None:
        raise ValueError("Provide at least one of 'sql' or 'explain_json'.")
    if isinstance(explain_json, str) and not explain_json.strip() and not (sql and sql.strip()):
        raise ValueError("Provide at least one non-empty 'sql' or 'explain_json'.")

    sources: list[str] = []
    index_patches: list[str] = []
    analyze_patches: list[str] = []
    reasons: dict[str, list[str]] = {}

    if sql and sql.strip():
        sources.append("sql")
        schema_report = audit_schema_text(sql, source_name="schema.sql")
        for f in schema_report["findings"]:
            patch = f.get("sql_patch", "")
            if patch and patch.upper().startswith("CREATE "):
                if patch not in index_patches:
                    index_patches.append(patch)
                reasons.setdefault(patch, []).append(f"{f['rule_id']}: {f['message']}")

    if explain_json is not None and not (isinstance(explain_json, str) and not explain_json.strip()):
        sources.append("explain_json")
        plan_report = audit_plan_text(
            explain_json,
            source_name="plan.json",
            seq_scan_rows=seq_scan_rows,
            drift_factor=drift_factor,
        )
        for f in plan_report["findings"]:
            patch = f.get("sql_patch", "")
            if not patch:
                continue
            if patch.upper().startswith("CREATE "):
                if patch not in index_patches:
                    index_patches.append(patch)
                reasons.setdefault(patch, []).append(f"{f['rule_id']}: {f['message']}")
            elif include_analyze and patch.upper().startswith("ANALYZE "):
                if patch not in analyze_patches:
                    analyze_patches.append(patch)
                reasons.setdefault(patch, []).append(f"{f['rule_id']}: {f['message']}")

    all_patches = index_patches + analyze_patches
    lines = [
        "-- Generated by postgres-optimizer-mcp (100% offline, MIT)",
        "-- IMPORTANT: Run CREATE INDEX CONCURRENTLY outside any BEGIN/COMMIT transaction block.",
    ]
    if include_timeouts and index_patches:
        lines.extend(
            [
                "SET lock_timeout = '5s';",
                "SET statement_timeout = '10min';",
            ]
        )
    lines.append("")
    if all_patches:
        for p in all_patches:
            for r in reasons.get(p, [])[:1]:
                lines.append(f"-- {r}")
            lines.append(p)
    else:
        lines.append("-- No concurrent index or ANALYZE patches needed.")

    return {
        "sources": sources,
        "total_index_patches": len(index_patches),
        "total_analyze_patches": len(analyze_patches),
        "patches": [
            {
                "sql": p,
                "kind": "index" if p.upper().startswith("CREATE ") else "analyze",
                "reasons": reasons.get(p, []),
            }
            for p in all_patches
        ],
        "index_sql": index_patches,
        "analyze_sql": analyze_patches,
        "script": "\n".join(lines) + "\n",
        "transaction_safe": False if index_patches else True,
        "notes": [
            "Execute CREATE INDEX CONCURRENTLY in autocommit mode (never inside BEGIN/COMMIT).",
            "If a concurrent build fails, drop the INVALID index before retrying: DROP INDEX CONCURRENTLY <name>;",
        ],
    }


def _stmt_lock_record(
    index: int,
    statement: str,
    table: str,
    operation: str,
    lock_mode: str,
    severity: str,
    blocks_reads: bool,
    blocks_writes: bool,
    rewrite_risk: bool,
    safe_online: bool,
    rule_id: str,
    reason: str,
    expand_contract_steps: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "index": index,
        "statement": statement[:220] + ("..." if len(statement) > 220 else ""),
        "table": table,
        "operation": operation,
        "lock_mode": lock_mode,
        "severity": severity,
        "blocks_reads": blocks_reads,
        "blocks_writes": blocks_writes,
        "rewrite_risk": rewrite_risk,
        "safe_online": safe_online,
        "rule_id": rule_id,
        "reason": reason,
        "expand_contract_steps": expand_contract_steps or [],
    }


def check_migration_locks(
    sql_text: str,
    source_name: str = "migration.sql",
    fail_on: str = "HIGH",
) -> dict[str, Any]:
    """Zero-downtime PostgreSQL migration lock-level & expand-contract safety gate."""
    cleaned = _strip_sql_comments(sql_text)
    stmts = _split_statements(cleaned)
    records: list[dict[str, Any]] = []
    in_tx = False
    tx_has_concurrent = False
    has_lock_timeout = bool(re.search(r"\bSET\s+(?:LOCAL\s+)?lock_timeout\b", cleaned, re.IGNORECASE))
    has_statement_timeout = bool(re.search(r"\bSET\s+(?:LOCAL\s+)?statement_timeout\b", cleaned, re.IGNORECASE))

    for i, stmt in enumerate(stmts, start=1):
        flat = re.sub(r"\s+", " ", stmt).strip()

        if re.match(r"^(?:BEGIN|START\s+TRANSACTION)\b", flat, re.IGNORECASE):
            in_tx = True
            continue
        if re.match(r"^(?:COMMIT|END|ROLLBACK|ABORT)\b", flat, re.IGNORECASE):
            in_tx = False
            continue
        if re.match(r"^SET\s+(?:LOCAL\s+)?(?:lock_timeout|statement_timeout|idle_in_transaction_session_timeout)\b", flat, re.IGNORECASE):
            records.append(
                _stmt_lock_record(
                    i, flat, "", "SET_TIMEOUT", "NONE", "LOW", False, False, False, True,
                    "PG-OK", "Sets defensive timeout guard before DDL.",
                )
            )
            continue

        # CREATE [UNIQUE] INDEX
        m_idx = re.match(
            r"^CREATE\s+(UNIQUE\s+)?INDEX\s+(CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:([a-zA-Z0-9_.\"]+)\s+)?ON\s+(?:ONLY\s+)?([a-zA-Z0-9_.\"]+)",
            flat,
            re.IGNORECASE,
        )
        if m_idx:
            concurrent = bool(m_idx.group(2))
            tbl = _clean_ident(m_idx.group(4))
            if concurrent and in_tx:
                tx_has_concurrent = True
                records.append(
                    _stmt_lock_record(
                        i, flat, tbl, "CREATE_INDEX_CONCURRENTLY_IN_TX", "SHARE UPDATE EXCLUSIVE",
                        "CRITICAL", False, False, False, False, "PG-MIG-006",
                        "CREATE INDEX CONCURRENTLY cannot execute inside a BEGIN/COMMIT transaction block.",
                        ["Remove BEGIN/COMMIT wrapper or run index creation in a separate autocommit migration."],
                    )
                )
            elif concurrent:
                records.append(
                    _stmt_lock_record(
                        i, flat, tbl, "CREATE_INDEX_CONCURRENTLY", "SHARE UPDATE EXCLUSIVE",
                        "LOW", False, False, False, True, "PG-OK",
                        "Online index build allows concurrent reads and writes.",
                    )
                )
            else:
                records.append(
                    _stmt_lock_record(
                        i, flat, tbl, "CREATE_INDEX", "SHARE",
                        "HIGH", False, True, False, False, "PG-MIG-001",
                        "Non-concurrent CREATE INDEX blocks all INSERT/UPDATE/DELETE until build completes.",
                        ["Replace with `CREATE INDEX CONCURRENTLY IF NOT EXISTS ...` outside a transaction block."],
                    )
                )
            continue

        # DROP INDEX
        m_di = re.match(r"^DROP\s+INDEX\s+(CONCURRENTLY\s+)?(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_.\"]+)", flat, re.IGNORECASE)
        if m_di:
            concurrent = bool(m_di.group(1))
            idx_name = _clean_ident(m_di.group(2))
            if concurrent and in_tx:
                tx_has_concurrent = True
                records.append(
                    _stmt_lock_record(
                        i, flat, idx_name, "DROP_INDEX_CONCURRENTLY_IN_TX", "SHARE UPDATE EXCLUSIVE",
                        "CRITICAL", False, False, False, False, "PG-MIG-006",
                        "DROP INDEX CONCURRENTLY cannot run inside a transaction block.",
                        ["Run outside BEGIN/COMMIT in autocommit mode."],
                    )
                )
            elif concurrent:
                records.append(
                    _stmt_lock_record(
                        i, flat, idx_name, "DROP_INDEX_CONCURRENTLY", "SHARE UPDATE EXCLUSIVE",
                        "LOW", False, False, False, True, "PG-OK",
                        "Online index drop avoids ACCESS EXCLUSIVE lock.",
                    )
                )
            else:
                records.append(
                    _stmt_lock_record(
                        i, flat, idx_name, "DROP_INDEX", "ACCESS EXCLUSIVE",
                        "MEDIUM", True, True, False, False, "PG-MIG-001",
                        "DROP INDEX without CONCURRENTLY takes ACCESS EXCLUSIVE lock.",
                        ["Use `DROP INDEX CONCURRENTLY IF EXISTS ...` outside a transaction block."],
                    )
                )
            continue

        # TRUNCATE
        m_tr = re.match(r"^TRUNCATE\s+(?:TABLE\s+)?([a-zA-Z0-9_.\"]+)", flat, re.IGNORECASE)
        if m_tr:
            records.append(
                _stmt_lock_record(
                    i, flat, _clean_ident(m_tr.group(1)), "TRUNCATE", "ACCESS EXCLUSIVE",
                    "CRITICAL", True, True, False, False, "PG-MIG-007",
                    "TRUNCATE acquires ACCESS EXCLUSIVE lock and irreversibly removes all rows.",
                    ["Confirm table is unused or archive data and delete in throttled batches."],
                )
            )
            continue

        # DROP TABLE
        m_dt = re.match(r"^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_.\"]+)", flat, re.IGNORECASE)
        if m_dt:
            records.append(
                _stmt_lock_record(
                    i, flat, _clean_ident(m_dt.group(1)), "DROP_TABLE", "ACCESS EXCLUSIVE",
                    "CRITICAL", True, True, False, False, "PG-MIG-003",
                    "DROP TABLE is irreversible and breaks active queries/replicas immediately.",
                    [
                        "Phase 1: Remove all application references and deploy.",
                        "Phase 2: Verify zero traffic via pg_stat_user_tables / pg_stat_statements.",
                        "Phase 3: Drop table in a dedicated cleanup migration.",
                    ],
                )
            )
            continue

        # VACUUM FULL / CLUSTER / REINDEX
        if re.match(r"^VACUUM\s+(?:\([^)]*\bfull\b[^)]*\)|FULL\b)", flat, re.IGNORECASE):
            records.append(
                _stmt_lock_record(
                    i, flat, "", "VACUUM_FULL", "ACCESS EXCLUSIVE",
                    "HIGH", True, True, True, False, "PG-MIG-007",
                    "VACUUM FULL rewrites the entire table under ACCESS EXCLUSIVE lock.",
                    ["Use pg_repack or regular autovacuum instead of VACUUM FULL in production."],
                )
            )
            continue
        if re.match(r"^CLUSTER\b", flat, re.IGNORECASE):
            records.append(
                _stmt_lock_record(
                    i, flat, "", "CLUSTER", "ACCESS EXCLUSIVE",
                    "HIGH", True, True, True, False, "PG-MIG-007",
                    "CLUSTER rewrites the table under ACCESS EXCLUSIVE lock.",
                    ["Use pg_repack for online clustering."],
                )
            )
            continue
        m_ri = re.match(r"^REINDEX\s+(?:TABLE|INDEX|DATABASE|SCHEMA)\s+(CONCURRENTLY\s+)?", flat, re.IGNORECASE)
        if m_ri:
            if m_ri.group(1) and in_tx:
                tx_has_concurrent = True
                records.append(
                    _stmt_lock_record(
                        i, flat, "", "REINDEX_CONCURRENTLY_IN_TX", "SHARE UPDATE EXCLUSIVE",
                        "CRITICAL", False, False, False, False, "PG-MIG-006",
                        "REINDEX CONCURRENTLY cannot execute inside a transaction block.",
                    )
                )
            elif m_ri.group(1):
                records.append(
                    _stmt_lock_record(
                        i, flat, "", "REINDEX_CONCURRENTLY", "SHARE UPDATE EXCLUSIVE",
                        "LOW", False, False, False, True, "PG-OK",
                        "Online REINDEX CONCURRENTLY avoids write blocking.",
                    )
                )
            else:
                records.append(
                    _stmt_lock_record(
                        i, flat, "", "REINDEX", "SHARE",
                        "HIGH", False, True, True, False, "PG-MIG-007",
                        "Standard REINDEX blocks writes while rebuilding the index.",
                        ["Use `REINDEX ... CONCURRENTLY` (PG 12+) outside a transaction block."],
                    )
                )
            continue

        # ALTER TABLE actions
        m_alt = re.match(
            r"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_.\"]+)\s+(.*)$",
            flat,
            re.IGNORECASE,
        )
        if m_alt:
            tbl = _clean_ident(m_alt.group(1))
            for action in _split_top_level_commas(m_alt.group(2)):
                act = action.strip()
                if re.match(r"^VALIDATE\s+CONSTRAINT\b", act, re.IGNORECASE):
                    records.append(
                        _stmt_lock_record(
                            i, act, tbl, "VALIDATE_CONSTRAINT", "SHARE UPDATE EXCLUSIVE",
                            "LOW", False, False, False, True, "PG-OK",
                            "Validates constraint online without blocking reads or writes.",
                        )
                    )
                elif re.match(r"^ADD\s+(?:CONSTRAINT\s+\S+\s+)?FOREIGN\s+KEY\b", act, re.IGNORECASE):
                    is_nv = bool(re.search(r"\bNOT\s+VALID\b", act, re.IGNORECASE))
                    records.append(
                        _stmt_lock_record(
                            i, act, tbl, "ADD_FOREIGN_KEY", "SHARE ROW EXCLUSIVE",
                            "LOW" if is_nv else "HIGH", False, True if not is_nv else False, False, is_nv,
                            "PG-OK" if is_nv else "PG-MIG-005",
                            "Metadata-only FK addition with NOT VALID."
                            if is_nv
                            else "Validates entire table under SHARE ROW EXCLUSIVE lock on both parent and child tables.",
                            [] if is_nv else [
                                "Step 1: Add FK with `NOT VALID` (brief metadata lock).",
                                "Step 2: Run `ALTER TABLE ... VALIDATE CONSTRAINT ...` (online).",
                            ],
                        )
                    )
                elif re.match(r"^ADD\s+(?:CONSTRAINT\s+\S+\s+)?CHECK\b", act, re.IGNORECASE):
                    is_nv = bool(re.search(r"\bNOT\s+VALID\b", act, re.IGNORECASE))
                    records.append(
                        _stmt_lock_record(
                            i, act, tbl, "ADD_CHECK", "ACCESS EXCLUSIVE" if not is_nv else "SHARE UPDATE EXCLUSIVE",
                            "LOW" if is_nv else "HIGH", not is_nv, not is_nv, False, is_nv,
                            "PG-OK" if is_nv else "PG-MIG-005",
                            "NOT VALID skips full-table scan during ACCESS EXCLUSIVE phase."
                            if is_nv
                            else "Scans entire table while holding ACCESS EXCLUSIVE lock.",
                            [] if is_nv else [
                                "Step 1: Add CHECK with `NOT VALID`.",
                                "Step 2: Run `ALTER TABLE ... VALIDATE CONSTRAINT ...`.",
                            ],
                        )
                    )
                elif re.match(r"^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_\"]+)\s+", act, re.IGNORECASE):
                    m_add = re.match(
                        r"^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_\"]+)\s+(.*)$",
                        act,
                        re.IGNORECASE,
                    )
                    assert m_add is not None
                    col = _clean_ident(m_add.group(1))
                    col_def = m_add.group(2)
                    if col in {"constraint", "primary", "unique", "foreign", "check"}:
                        continue
                    has_nn = bool(re.search(r"\bNOT\s+NULL\b", col_def, re.IGNORECASE))
                    has_def = bool(re.search(r"\bDEFAULT\b", col_def, re.IGNORECASE))
                    volatile = bool(VOLATILE_DEFAULT_RE.search(col_def)) if has_def else False
                    if has_nn and not has_def:
                        records.append(
                            _stmt_lock_record(
                                i, act, tbl, "ADD_COLUMN_NOT_NULL", "ACCESS EXCLUSIVE",
                                "CRITICAL", True, True, False, False, "PG-MIG-002",
                                f"Adding '{col}' NOT NULL without DEFAULT fails on non-empty tables and blocks traffic.",
                                [
                                    f"Step 1: ADD COLUMN {col} <type> (nullable).",
                                    f"Step 2: Backfill {col} in batches with sleep/throttle.",
                                    f"Step 3: ADD CONSTRAINT chk_{tbl}_{col}_nn CHECK ({col} IS NOT NULL) NOT VALID.",
                                    f"Step 4: VALIDATE CONSTRAINT chk_{tbl}_{col}_nn.",
                                    f"Step 5: ALTER COLUMN {col} SET NOT NULL (metadata-only on PG 12+).",
                                ],
                            )
                        )
                    elif has_nn and volatile:
                        records.append(
                            _stmt_lock_record(
                                i, act, tbl, "ADD_COLUMN_VOLATILE_DEFAULT", "ACCESS EXCLUSIVE",
                                "HIGH", True, True, True, False, "PG-MIG-002",
                                f"Volatile DEFAULT on '{col}' triggers a full table rewrite under ACCESS EXCLUSIVE.",
                                [
                                    f"Step 1: Add {col} nullable with no volatile default.",
                                    "Step 2: Backfill in batches, then apply CHECK NOT VALID -> VALIDATE -> SET NOT NULL.",
                                ],
                            )
                        )
                    else:
                        records.append(
                            _stmt_lock_record(
                                i, act, tbl, "ADD_COLUMN_SAFE", "ACCESS EXCLUSIVE",
                                "LOW", True, True, False, True, "PG-OK",
                                f"Metadata-only column addition on PG 11+ (brief lock — guard with lock_timeout).",
                            )
                        )
                elif re.match(r"^DROP\s+COLUMN\b", act, re.IGNORECASE):
                    records.append(
                        _stmt_lock_record(
                            i, act, tbl, "DROP_COLUMN", "ACCESS EXCLUSIVE",
                            "HIGH", True, True, False, False, "PG-MIG-003",
                            "DROP COLUMN breaks older running app replicas immediately.",
                            [
                                "Phase 1 (Deploy A): Stop reading/writing the column in application code.",
                                "Phase 2 (Migration B): Run DROP COLUMN once old replicas are drained.",
                            ],
                        )
                    )
                elif re.match(r"^ALTER\s+(?:COLUMN\s+)?[a-zA-Z0-9_\"]+\s+(?:SET\s+DATA\s+)?TYPE\b", act, re.IGNORECASE):
                    records.append(
                        _stmt_lock_record(
                            i, act, tbl, "ALTER_COLUMN_TYPE", "ACCESS EXCLUSIVE",
                            "HIGH", True, True, True, False, "PG-MIG-003",
                            "Changing column type can rewrite the entire table under ACCESS EXCLUSIVE lock.",
                            [
                                "Phase 1: Add new column with desired type.",
                                "Phase 2: Dual-write both columns from application code.",
                                "Phase 3: Backfill historical rows in batches.",
                                "Phase 4: Switch reads to new column, then drop old column in a later deploy.",
                            ],
                        )
                    )
                elif re.match(r"^ALTER\s+(?:COLUMN\s+)?([a-zA-Z0-9_\"]+)\s+SET\s+NOT\s+NULL\b", act, re.IGNORECASE):
                    m_snn = re.match(r"^ALTER\s+(?:COLUMN\s+)?([a-zA-Z0-9_\"]+)\s+SET\s+NOT\s+NULL\b", act, re.IGNORECASE)
                    col = _clean_ident(m_snn.group(1)) if m_snn else "col"
                    records.append(
                        _stmt_lock_record(
                            i, act, tbl, "SET_NOT_NULL", "ACCESS EXCLUSIVE",
                            "MEDIUM", True, True, False, False, "PG-MIG-004",
                            "Direct SET NOT NULL scans the entire table under ACCESS EXCLUSIVE unless proven by a validated CHECK.",
                            [
                                f"Step 1: ADD CONSTRAINT chk_{tbl}_{col}_nn CHECK ({col} IS NOT NULL) NOT VALID;",
                                f"Step 2: VALIDATE CONSTRAINT chk_{tbl}_{col}_nn;",
                                f"Step 3: ALTER COLUMN {col} SET NOT NULL; (PG 12+ skips full scan)",
                            ],
                        )
                    )
                elif re.match(r"^RENAME\s+", act, re.IGNORECASE):
                    records.append(
                        _stmt_lock_record(
                            i, act, tbl, "RENAME", "ACCESS EXCLUSIVE",
                            "HIGH", True, True, False, False, "PG-MIG-007",
                            "Renaming a table/column breaks in-flight app queries and takes ACCESS EXCLUSIVE lock.",
                            [
                                "Phase 1: Add new column (or view alias) and dual-write.",
                                "Phase 2: Switch all readers/writers to the new name.",
                                "Phase 3: Remove the old column in a later migration.",
                            ],
                        )
                    )

    max_lock = "NONE"
    max_sev = "NONE"
    requires_ec = False
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in records:
        sev = r["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(max_sev, 0):
            max_sev = sev
        if LOCK_RANK.get(r["lock_mode"], 0) > LOCK_RANK.get(max_lock, 0):
            max_lock = r["lock_mode"]
        if r["expand_contract_steps"]:
            requires_ec = True

    threshold = SEVERITY_RANK.get(fail_on.upper(), SEVERITY_RANK["HIGH"])
    gate_pass = True
    if threshold > 0 and SEVERITY_RANK.get(max_sev, 0) >= threshold:
        gate_pass = False

    verdict = "BLOCK" if counts["CRITICAL"] > 0 or not gate_pass else ("WARN" if counts["MEDIUM"] > 0 else "PASS")
    warnings: list[str] = []
    if records and not has_lock_timeout:
        warnings.append("Missing `SET lock_timeout = '2s';` — DDL waiting on a lock can stall the entire connection pool.")
    if records and not has_statement_timeout:
        warnings.append("Missing `SET statement_timeout = '30s';` — consider bounding DDL runtime.")
    if tx_has_concurrent:
        warnings.append("CONCURRENTLY statement detected inside a transaction block (will fail on PostgreSQL).")

    return {
        "source": source_name,
        "gate_pass": gate_pass,
        "fail_on": fail_on.upper(),
        "verdict": verdict,
        "max_lock_level": max_lock,
        "max_severity": max_sev,
        "requires_expand_contract": requires_ec,
        "has_lock_timeout": has_lock_timeout,
        "has_statement_timeout": has_statement_timeout,
        "severity_counts": counts,
        "total_statements_flagged": len(records),
        "warnings": warnings,
        "recommended_preamble": "SET lock_timeout = '2s';\nSET statement_timeout = '30s';",
        "statements": records,
    }


def render_markdown(report: dict[str, Any]) -> str:
    sc = report["severity_counts"]
    lines = [
        f"# Postgres Optimizer Audit (`{report['mode']}`) — `{report['source']}`",
        "",
        f"- **Health Score:** **{report['score']} / 100** (Grade **{report['grade']}**) | **Verdict:** `{report['verdict']}`",
        f"- **Findings:** `{report['total_findings']}` (CRITICAL `{sc['CRITICAL']}` | HIGH `{sc['HIGH']}` | MEDIUM `{sc['MEDIUM']}` | LOW `{sc['LOW']}`)",
        "",
        "## Metrics",
        "",
    ]
    for k, v in report["metrics"].items():
        lines.append(f"- **{k}:** `{v}`")
    lines.append("")

    if report["findings"]:
        lines.extend(
            [
                "## Findings",
                "",
                "| Severity | Rule | Target | Issue |",
                "|---|---|---|---|",
            ]
        )
        for f in report["findings"]:
            msg = f["message"].replace("|", "\\|")
            tgt = f["target"].replace("|", "\\|")
            lines.append(f"| `{f['severity']}` | `{f['rule_id']}` | `{tgt}` | {msg} |")
        lines.append("")
    else:
        lines.append("No Postgres schema or plan issues detected.\n")

    if report["sql_patches"]:
        lines.extend(
            [
                "## Ready-to-Run SQL Patches",
                "",
                "```sql",
                "-- Run CREATE INDEX CONCURRENTLY outside a transaction block.",
                *report["sql_patches"],
                "```",
            ]
        )
    return "\n".join(lines) + "\n"


def render_lock_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# PostgreSQL Migration Lock Gate — `{report['source']}`",
        "",
        f"- **Gate Pass:** `{report['gate_pass']}` (`fail_on={report['fail_on']}`) | **Verdict:** `{report['verdict']}`",
        f"- **Max Lock Level:** `{report['max_lock_level']}` | **Expand-Contract Required:** `{report['requires_expand_contract']}`",
        "",
    ]
    if report["warnings"]:
        lines.append("## Warnings")
        lines.append("")
        for w in report["warnings"]:
            lines.append(f"- {w}")
        lines.append("")
    if report["statements"]:
        lines.extend(
            [
                "## Statement Lock Matrix",
                "",
                "| # | Severity | Operation | Lock Mode | Reads/Writes Blocked | Notes |",
                "|---|---|---|---|---|---|",
            ]
        )
        for s in report["statements"]:
            bw = f"R:{'Y' if s['blocks_reads'] else 'N'} / W:{'Y' if s['blocks_writes'] else 'N'}"
            reason = s["reason"].replace("|", "\\|")
            lines.append(
                f"| {s['index']} | `{s['severity']}` | `{s['operation']}` | `{s['lock_mode']}` | {bw} | {reason} |"
            )
    else:
        lines.append("No DDL lock hazards detected.\n")
    return "\n".join(lines) + "\n"
