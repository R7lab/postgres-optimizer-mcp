FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.R7lab/postgres-optimizer-mcp" \
      org.opencontainers.image.title="postgres-optimizer-mcp" \
      org.opencontainers.image.description="Zero-dependency offline PostgreSQL Schema, EXPLAIN JSON, Migration Lock & Concurrent Index Optimizer MCP server" \
      org.opencontainers.image.url="https://github.com/R7lab/postgres-optimizer-mcp" \
      org.opencontainers.image.source="https://github.com/R7lab/postgres-optimizer-mcp" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY LICENSE pyproject.toml README.md /app/
COPY postgres_optimizer_mcp/ /app/postgres_optimizer_mcp/

RUN useradd --system --no-create-home --uid 10001 appuser

USER 10001:10001

ENTRYPOINT ["python3", "-m", "postgres_optimizer_mcp", "--stdio"]
CMD []
