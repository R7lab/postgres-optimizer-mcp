"""Allow running the MCP server via `python -m postgres_optimizer_mcp`."""

from .server import main

if __name__ == "__main__":
    raise SystemExit(main())
