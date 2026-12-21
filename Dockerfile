# syntax=docker/dockerfile:1.7

# ---- Builder stage: Python 3.12 + uv ----
FROM ghcr.io/astral-sh/uv:0.5-python3.12-bookworm-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0

WORKDIR /app

COPY pyproject.toml uv.lock LICENSE ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project

COPY alembic.ini ./
COPY apps ./apps
COPY policies ./policies
COPY evals ./evals

RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev

# ---- Runtime stage: minimal non-root image ----
FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app"

RUN groupadd --system --gid 10001 mcpuser \
    && useradd --system --uid 10001 --gid mcpuser --create-home --home-dir /home/mcpuser mcpuser

WORKDIR /app

COPY --from=builder --chown=mcpuser:mcpuser /app/.venv /app/.venv
COPY --from=builder --chown=mcpuser:mcpuser /app/apps /app/apps
COPY --from=builder --chown=mcpuser:mcpuser /app/policies /app/policies
COPY --from=builder --chown=mcpuser:mcpuser /app/evals /app/evals
COPY --from=builder --chown=mcpuser:mcpuser /app/alembic.ini /app/alembic.ini
COPY --from=builder --chown=mcpuser:mcpuser /app/pyproject.toml /app/pyproject.toml
COPY --from=builder --chown=mcpuser:mcpuser /app/LICENSE /app/LICENSE

USER mcpuser

EXPOSE 8000

CMD ["uvicorn", "apps.gateway.app:create_gateway_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
