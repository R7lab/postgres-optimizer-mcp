#!/usr/bin/env python3
"""Standalone pure-stdlib MCP 2025-03-26 server for PostgreSQL Schema, EXPLAIN JSON,
Migration Lock & Concurrent Index Optimization.

Zero external dependencies, zero API keys, 100% offline local computation.

Supports both transports:
- stdio (default, or `--stdio`): Claude Desktop, Cursor, Windsurf, Cline, etc.
  Zero stray stdout logs; all diagnostics go strictly to stderr.
- Streamable HTTP (`--http --port 8080`): JSON-RPC 2.0 over POST /mcp (or POST /),
  GET /healthz, DELETE /mcp (204), GET /mcp (405).
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
import threading
from typing import Any
import uuid

from . import __version__
from .engine import (
    audit_plan_text,
    audit_schema_text,
    check_migration_locks,
    generate_concurrent_indexes,
    render_lock_markdown,
    render_markdown,
)

SERVER_NAME = "postgres-optimizer-mcp"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_CONTENT_LEN = 2 * 1024 * 1024  # 2M chars
MAX_LABEL_LEN = 128

_VALID_FAIL_ON = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")

_READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_sql_schema",
        "title": "PostgreSQL Schema, Query & Migration Static Audit",
        "description": (
            "Statically audit PostgreSQL .sql schema, migration, or query text completely offline. "
            "Detects missing foreign-key indexes, CREATE INDEX without CONCURRENTLY, unsafe ADD COLUMN ... NOT NULL, "
            "DROP COLUMN / ALTER TYPE hazards, unvalidated FK/CHECK constraints, CONCURRENTLY inside transactions, "
            "SELECT *, leading-wildcard LIKE/ILIKE, unbounded UPDATE/DELETE, legacy SERIAL/TIMESTAMP, and missing PKs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "Raw PostgreSQL DDL, migration, or query SQL string to audit.",
                },
                "source_name": {
                    "type": "string",
                    "default": "schema.sql",
                    "description": "Optional filename/label shown in the audit report.",
                },
                "include_markdown": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true, include a formatted Markdown audit report alongside JSON.",
                },
            },
            "required": ["sql"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "analyze_explain_plan",
        "title": "PostgreSQL EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) Analyzer",
        "description": (
            "Parse PostgreSQL EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) output offline to pinpoint performance bottlenecks: "
            "large Seq Scans, Sort spills to disk (external merge), 10x+ planner row-estimate drift, multi-batch Hash spills, "
            "temp blocks written, low shared buffer cache hit ratio (<90%), high filter discard ratios, and dominant slow leaf nodes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "explain_json": {
                    "type": "string",
                    "description": "Raw JSON string produced by EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON).",
                },
                "source_name": {
                    "type": "string",
                    "default": "plan.json",
                    "description": "Optional label for the query/plan report.",
                },
                "seq_scan_rows": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 5000,
                    "description": "Minimum actual or planned rows for flagging a Seq Scan (default: 5000).",
                },
                "drift_factor": {
                    "type": "number",
                    "minimum": 1.1,
                    "default": 10.0,
                    "description": "Row-estimate drift multiplier threshold (default: 10.0x).",
                },
                "include_markdown": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true, include a formatted Markdown audit report alongside JSON.",
                },
            },
            "required": ["explain_json"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "generate_concurrent_indexes",
        "title": "PostgreSQL Concurrent Index & ANALYZE Patch Generator",
        "description": (
            "Generate deduplicated, ready-to-run CREATE INDEX CONCURRENTLY IF NOT EXISTS SQL patches "
            "(plus optional ANALYZE statements and lock/statement timeout guards) from PostgreSQL schema SQL, "
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON), or both combined."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "Optional PostgreSQL DDL/migration SQL string to derive missing FK and concurrent index patches.",
                },
                "explain_json": {
                    "type": "string",
                    "description": "Optional raw JSON string from EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON).",
                },
                "seq_scan_rows": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 5000,
                    "description": "Minimum rows for Seq Scan index generation (default: 5000).",
                },
                "drift_factor": {
                    "type": "number",
                    "minimum": 1.1,
                    "default": 10.0,
                    "description": "Row-estimate drift multiplier threshold for ANALYZE hints (default: 10.0x).",
                },
                "include_analyze": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include ANALYZE <table>; statements for planner row-estimate drift.",
                },
                "include_timeouts": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include SET lock_timeout / statement_timeout preamble in the SQL script.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "check_migration_locks",
        "title": "Zero-Downtime Migration Lock & Expand-Contract Gate",
        "description": (
            "CI/PR safety gate for PostgreSQL migration SQL. Maps every DDL statement to its exact PostgreSQL lock mode "
            "(ACCESS EXCLUSIVE, SHARE ROW EXCLUSIVE, SHARE, SHARE UPDATE EXCLUSIVE), read/write blocking risk, rewrite risk, "
            "CONCURRENTLY-in-transaction bugs, missing lock_timeout guards, and step-by-step expand-contract remediation recipes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": "PostgreSQL migration SQL string to evaluate.",
                },
                "source_name": {
                    "type": "string",
                    "default": "migration.sql",
                    "description": "Optional migration filename/label.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": list(_VALID_FAIL_ON),
                    "default": "HIGH",
                    "description": "Minimum severity that fails the CI gate ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', or 'NONE').",
                },
                "include_markdown": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true, include a Markdown lock matrix summary alongside JSON.",
                },
            },
            "required": ["sql"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
]

_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {t["name"]: t["inputSchema"] for t in TOOLS}


def _check_unexpected_args(tool_name: str, args: dict[str, Any]) -> None:
    allowed = set(_TOOL_SCHEMAS[tool_name]["properties"].keys())
    extra = sorted(set(args.keys()) - allowed)
    if extra:
        raise ValueError(f"Unexpected argument(s) for '{tool_name}': {', '.join(extra)}")


def _validate_str(
    args: dict[str, Any],
    key: str,
    *,
    required: bool = False,
    max_len: int = MAX_CONTENT_LEN,
    default: str = "",
) -> str:
    if key not in args or args[key] is None:
        if required:
            raise ValueError(f"Missing required argument '{key}'.")
        return default
    val = args[key]
    if not isinstance(val, str):
        raise ValueError(f"'{key}' must be a string.")
    if len(val) > max_len:
        raise ValueError(f"'{key}' exceeds maximum length ({max_len} chars).")
    if required and not val.strip():
        raise ValueError(f"'{key}' must not be empty.")
    return val


def _validate_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, bool):
        raise ValueError(f"'{key}' must be a boolean.")
    return val


def _validate_int(args: dict[str, Any], key: str, default: int, *, minimum: int = 1) -> int:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"'{key}' must be an integer.")
    if val < minimum:
        raise ValueError(f"'{key}' must be >= {minimum}.")
    return val


def _validate_float(args: dict[str, Any], key: str, default: float, *, minimum: float = 1.1) -> float:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"'{key}' must be a number.")
    fval = float(val)
    if fval < minimum:
        raise ValueError(f"'{key}' must be >= {minimum}.")
    return fval


def _validate_enum(args: dict[str, Any], key: str, allowed: tuple[str, ...], default: str) -> str:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, str) or val.upper() not in allowed:
        raise ValueError(f"'{key}' must be one of {list(allowed)}.")
    return val.upper()


def execute_tool(name: str, arguments: dict[str, Any] | None) -> tuple[bool, dict[str, Any] | str]:
    """Execute one MCP tool safely. Returns (is_error, payload)."""
    if name not in _TOOL_SCHEMAS:
        return True, f"Unknown tool: {name!r}"

    args = {} if arguments is None else arguments
    if not isinstance(args, dict):
        return True, "Tool arguments must be a JSON object."

    try:
        _check_unexpected_args(name, args)

        if name == "audit_sql_schema":
            sql = _validate_str(args, "sql", required=True)
            source_name = (
                _validate_str(args, "source_name", max_len=MAX_LABEL_LEN, default="schema.sql").strip()
                or "schema.sql"
            )
            include_md = _validate_bool(args, "include_markdown", False)
            report = audit_schema_text(sql, source_name=source_name)
            if include_md:
                report["markdown"] = render_markdown(report)
            return False, report

        if name == "analyze_explain_plan":
            explain_json = _validate_str(args, "explain_json", required=True)
            source_name = (
                _validate_str(args, "source_name", max_len=MAX_LABEL_LEN, default="plan.json").strip()
                or "plan.json"
            )
            seq_scan_rows = _validate_int(args, "seq_scan_rows", 5000, minimum=1)
            drift_factor = _validate_float(args, "drift_factor", 10.0, minimum=1.1)
            include_md = _validate_bool(args, "include_markdown", False)
            report = audit_plan_text(
                explain_json,
                source_name=source_name,
                seq_scan_rows=seq_scan_rows,
                drift_factor=drift_factor,
            )
            if include_md:
                report["markdown"] = render_markdown(report)
            return False, report

        if name == "generate_concurrent_indexes":
            sql = _validate_str(args, "sql", required=False, default="")
            explain_json = _validate_str(args, "explain_json", required=False, default="")
            seq_scan_rows = _validate_int(args, "seq_scan_rows", 5000, minimum=1)
            drift_factor = _validate_float(args, "drift_factor", 10.0, minimum=1.1)
            include_analyze = _validate_bool(args, "include_analyze", True)
            include_timeouts = _validate_bool(args, "include_timeouts", True)
            result = generate_concurrent_indexes(
                sql=sql or None,
                explain_json=explain_json or None,
                seq_scan_rows=seq_scan_rows,
                drift_factor=drift_factor,
                include_analyze=include_analyze,
                include_timeouts=include_timeouts,
            )
            return False, result

        if name == "check_migration_locks":
            sql = _validate_str(args, "sql", required=True)
            source_name = (
                _validate_str(args, "source_name", max_len=MAX_LABEL_LEN, default="migration.sql").strip()
                or "migration.sql"
            )
            fail_on = _validate_enum(args, "fail_on", _VALID_FAIL_ON, "HIGH")
            include_md = _validate_bool(args, "include_markdown", False)
            report = check_migration_locks(sql, source_name=source_name, fail_on=fail_on)
            if include_md:
                report["markdown"] = render_lock_markdown(report)
            return False, report

        return True, f"Unhandled tool: {name!r}"

    except ValueError as exc:
        return True, f"Invalid input: {exc}"
    except Exception as exc:
        return True, f"Tool execution error ({type(exc).__name__}): {exc}"


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def handle_rpc_message(msg: Any) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request or notification. Returns None for notifications."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object.")

    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_error(msg.get("id"), -32600, "Invalid Request: missing or invalid 'method'.")

    is_notification = "id" not in msg
    req_id = msg.get("id")
    params = msg.get("params")
    if params is None:
        params = {}
    elif not isinstance(params, dict):
        if is_notification:
            return None
        return _jsonrpc_error(req_id, -32602, "Invalid params: expected object.")

    if method.startswith("notifications/") or is_notification:
        return None

    if method == "initialize":
        requested_ver = params.get("protocolVersion")
        proto = requested_ver if requested_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": proto,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": __version__,
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOLS})

    if method == "tools/call":
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(req_id, -32602, "Invalid params: missing tool 'name'.")
        if tool_name not in _TOOL_SCHEMAS:
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name!r}")
        tool_args = params.get("arguments", {})
        is_error, payload = execute_tool(tool_name, tool_args)
        text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, ensure_ascii=False)
        return _jsonrpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": text}],
                "isError": is_error,
            },
        )

    if method in ("resources/list", "resources/templates/list"):
        key = "resources" if method == "resources/list" else "resourceTemplates"
        return _jsonrpc_result(req_id, {key: []})

    if method == "prompts/list":
        return _jsonrpc_result(req_id, {"prompts": []})

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method!r}")


def run_stdio() -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout."""
    stdout = sys.stdout
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            err = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            stdout.write(json.dumps(err, separators=(",", ":")) + "\n")
            stdout.flush()
            continue

        if isinstance(parsed, list):
            if not parsed:
                err = _jsonrpc_error(None, -32600, "Invalid Request: empty batch.")
                stdout.write(json.dumps(err, separators=(",", ":")) + "\n")
                stdout.flush()
                continue
            responses = []
            for item in parsed:
                resp = handle_rpc_message(item)
                if resp is not None:
                    responses.append(resp)
            if responses:
                stdout.write(json.dumps(responses, separators=(",", ":")) + "\n")
                stdout.flush()
        else:
            resp = handle_rpc_message(parsed)
            if resp is not None:
                stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
                stdout.flush()
    return 0


class _SessionStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: set[str] = set()

    def create(self) -> str:
        sid = uuid.uuid4().hex
        with self._lock:
            if len(self._sessions) > 4096:
                self._sessions.clear()
            self._sessions.add(sid)
        return sid

    def delete(self, sid: str) -> None:
        with self._lock:
            self._sessions.discard(sid)


def _make_http_handler(sessions: _SessionStore) -> type[BaseHTTPRequestHandler]:
    class MCPHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stderr.write(f"[{SERVER_NAME}] {self.address_string()} - {format % args}\n")

        def _send_cors_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
            )
            self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id")

        def _send_json(self, status: int, body: Any, *, session_id: str | None = None) -> None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(data)

        def _send_empty(self, status: int, *, allow: str | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            if allow:
                self.send_header("Allow", allow)
            self._send_cors_headers()
            self.end_headers()

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send_empty(204)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                self._send_json(
                    200,
                    {"status": "ok", "server": SERVER_NAME, "version": __version__, "tools": len(TOOLS)},
                )
                return
            if path == "/":
                self._send_json(
                    200,
                    {
                        "name": SERVER_NAME,
                        "version": __version__,
                        "protocol": DEFAULT_PROTOCOL_VERSION,
                        "transport": "streamable-http",
                        "endpoint": "/mcp",
                        "tools": [t["name"] for t in TOOLS],
                    },
                )
                return
            if path == "/mcp":
                self._send_empty(405, allow="POST, DELETE, OPTIONS")
                return
            self._send_json(404, {"error": "Not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in ("/mcp", "/"):
                self._send_json(404, {"error": "Not found"})
                return
            sid = self.headers.get("Mcp-Session-Id")
            if sid:
                sessions.delete(sid)
            self._send_empty(204)

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in ("/mcp", "/"):
                self._send_json(404, {"error": "Not found"})
                return

            cl_raw = self.headers.get("Content-Length")
            try:
                content_length = int(cl_raw) if cl_raw is not None else 0
            except ValueError:
                self._send_json(400, _jsonrpc_error(None, -32700, "Invalid Content-Length header."))
                return
            if content_length < 0 or content_length > MAX_HTTP_BODY_BYTES:
                self._send_json(413, _jsonrpc_error(None, -32600, "Request body exceeds 4 MiB limit."))
                return

            raw_body = self.rfile.read(content_length) if content_length > 0 else b""
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, _jsonrpc_error(None, -32700, f"Parse error: {exc}"))
                return

            sid = self.headers.get("Mcp-Session-Id")
            if isinstance(parsed, list):
                if not parsed:
                    self._send_json(400, _jsonrpc_error(None, -32600, "Invalid Request: empty batch."))
                    return
                responses = []
                for item in parsed:
                    if isinstance(item, dict) and item.get("method") == "initialize" and not sid:
                        sid = sessions.create()
                    resp = handle_rpc_message(item)
                    if resp is not None:
                        responses.append(resp)
                if not responses:
                    self._send_empty(202)
                else:
                    self._send_json(200, responses, session_id=sid)
                return

            if isinstance(parsed, dict) and parsed.get("method") == "initialize" and not sid:
                sid = sessions.create()
            resp = handle_rpc_message(parsed)
            if resp is None:
                self._send_empty(202)
            else:
                self._send_json(200, resp, session_id=sid)

    return MCPHTTPHandler


def run_http(host: str, port: int) -> int:
    sessions = _SessionStore()
    server = ThreadingHTTPServer((host, port), _make_http_handler(sessions))
    sys.stderr.write(
        f"[{SERVER_NAME}] v{__version__} listening on http://{host}:{port}/mcp (Streamable HTTP, MCP {DEFAULT_PROTOCOL_VERSION})\n"
    )
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="postgres-optimizer-mcp",
        description=(
            "Zero-dependency offline PostgreSQL Schema, EXPLAIN JSON, Migration Lock & "
            "Concurrent Index Optimizer MCP server (pure Python stdlib)."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stdio", action="store_true", help="Run over stdio transport (default).")
    mode.add_argument("--http", action="store_true", help="Run over Streamable HTTP transport.")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8080, help="HTTP bind port (default: 8080).")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.http:
        return run_http(args.host, args.port)
    return run_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
