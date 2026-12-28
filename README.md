# postgres-optimizer-mcp

Zero-dependency, 100% offline open-source **PostgreSQL Schema, EXPLAIN JSON, Migration Lock & Concurrent Index Optimizer** MCP server (`2025-03-26`), built strictly on the Python 3.10+ standard library.

- **No API keys**, **no database connection required**, **no pip runtime dependencies**, **no network calls** (`openWorldHint: false`)
- Dual transport: **stdio** (Claude Desktop, Cursor, Windsurf, Cline) & **Streamable HTTP** (`--http --port 8080`)
- Multi-arch GHCR container: `ghcr.io/r7lab/postgres-optimizer-mcp:1.0.0` (`linux/amd64`, `linux/arm64`, non-root UID `10001`)
- Official MCP Registry: `io.github.R7lab/postgres-optimizer-mcp`

## Tools

| Tool | Purpose |
| --- | --- |
| `audit_sql_schema` | Static PostgreSQL DDL/query audit: missing foreign-key indexes, `CREATE INDEX` without `CONCURRENTLY`, unsafe `ADD COLUMN ... NOT NULL`, `DROP COLUMN` / `ALTER TYPE`, unvalidated FK/CHECK constraints, `CONCURRENTLY` inside `BEGIN/COMMIT`, `SELECT *`, leading-wildcard `LIKE`/`ILIKE`, unbounded `UPDATE`/`DELETE`, legacy `SERIAL`/`TIMESTAMP`, floating-point money columns, and missing PKs. |
| `analyze_explain_plan` | Parses `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` to detect large `Seq Scan`s, external disk `Sort` spills, 10x+ planner row-estimate drift, multi-batch `Hash` spills, temp blocks written, low shared buffer hit ratio (`< 90%`), high filter discard ratios, and dominant slow leaf nodes. |
| `generate_concurrent_indexes` | Emits deduplicated, ready-to-run `CREATE INDEX CONCURRENTLY IF NOT EXISTS ...` SQL patches (plus optional `ANALYZE` statements and `lock_timeout` / `statement_timeout` preamble) from schema SQL, EXPLAIN JSON, or both combined. |
| `check_migration_locks` | Zero-downtime CI/PR migration safety gate mapping each DDL statement to its PostgreSQL lock mode (`ACCESS EXCLUSIVE`, `SHARE ROW EXCLUSIVE`, `SHARE`, `SHARE UPDATE EXCLUSIVE`), read/write blocking risk, rewrite risk, `CONCURRENTLY`-in-transaction bugs, and step-by-step expand-contract remediation recipes. |

All 4 tools declare `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`.

## Quick Start

### 1. Docker / GHCR OCI (stdio)

```json
{
  "mcpServers": {
    "postgres-optimizer": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/r7lab/postgres-optimizer-mcp:1.0.0"]
    }
  }
}
```

### 2. Local Python (stdio, zero dependencies)

```bash
pip install git+https://github.com/R7lab/postgres-optimizer-mcp.git
postgres-optimizer-mcp --stdio
```

Or directly from a clone:

```bash
python3 -m postgres_optimizer_mcp --stdio
```

### 3. Streamable HTTP

```bash
python3 -m postgres_optimizer_mcp --http --host 127.0.0.1 --port 8080
```

Endpoints:
- `POST /mcp` — JSON-RPC 2.0 (`Mcp-Session-Id` issued on `initialize`)
- `GET /healthz` — health & tool count
- `GET /mcp` — `405 Method Not Allowed`
- `DELETE /mcp` — `204 No Content` (session cleanup)

## Related Tools & Hosted Ecosystem

- **Postgres SQL Schema, EXPLAIN Plan & Index Optimizer Pro (`$9`)**: Standalone offline Python CLI bundle for `.sql` schema/migration audits, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` diagnostics, lock-mode checks, and concurrent index patches — **[postgres-sql-schema-explain-plan-index-optimizer-pro](https://www.agensi.io/skills/postgres-sql-schema-explain-plan-index-optimizer-pro)**.
- **Production Incident Postmortem & SLO Runbook Pro (`$7`)**: Pair offline Postgres diagnostics with automated incident timelines, log forensics, and SLO burn-rate postmortems — **[prod-incident-postmortem-log-forensics-slo-runbook-pro](https://www.agensi.io/skills/prod-incident-postmortem-log-forensics-slo-runbook-pro)**.
- **Hosted Remote MCP Hub**: Explore R7lab's live remote Streamable HTTP MCP suite at **[https://r7ai.xyz/mcp](https://r7ai.xyz/mcp)**.

## Development & Tests

```bash
python3 -m compileall -q postgres_optimizer_mcp tests
python3 -m unittest discover -s tests -v
```

## License

MIT © 2026 R7lab
