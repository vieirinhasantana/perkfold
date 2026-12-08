# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ARG INSTALL_POSTGRES=true
ARG INSTALL_CRYPTO=false

COPY --from=ghcr.io/astral-sh/uv:0.7 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN EXTRAS=""; \
    if [ "$INSTALL_POSTGRES" = "true" ]; then EXTRAS="$EXTRAS --extra postgres"; fi; \
    if [ "$INSTALL_CRYPTO" = "true" ]; then EXTRAS="$EXTRAS --extra crypto"; fi; \
    uv sync --frozen --no-dev --no-install-project $EXTRAS

COPY README.md LICENSE ./
COPY src ./src
RUN EXTRAS=""; \
    if [ "$INSTALL_POSTGRES" = "true" ]; then EXTRAS="$EXTRAS --extra postgres"; fi; \
    if [ "$INSTALL_CRYPTO" = "true" ]; then EXTRAS="$EXTRAS --extra crypto"; fi; \
    uv sync --frozen --no-dev --no-editable $EXTRAS

FROM python:3.12-slim AS runtime

RUN groupadd --system appuser \
    && useradd --system --gid appuser --create-home appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /data

WORKDIR /app

COPY --from=builder --chown=appuser:appuser /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PERKFOLD_HOST=0.0.0.0 \
    PERKFOLD_PORT=8001 \
    PERKFOLD_WORKERS=1 \
    PERKFOLD_DB_PATH=/data/perkfold.db \
    PERKFOLD_POLICY_PATH=/app/policy.yaml

USER appuser
EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; port = os.environ.get('PERKFOLD_PORT', '8001'); urllib.request.urlopen(f'http://127.0.0.1:{port}/ready', timeout=3)"]

CMD ["python", "-m", "perkfold"]
