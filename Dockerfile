# syntax=docker/dockerfile:1
# Multi-stage build: compile the Control Tower UI, then run the API on python:3.12-slim.

FROM node:20-slim AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TRUSTGATE_DATA_DIR=/app/var \
    SANDBOX_BACKEND=local \
    PORT=8000

WORKDIR /app

# Dependencies first so Docker caches this layer across source-only changes.
COPY requirements.txt ./
RUN pip install -r requirements.txt

# Application packages. No .env is copied: secrets arrive at runtime only.
COPY api ./api
COPY core ./core
COPY intel ./intel
COPY sandbox ./sandbox
COPY mcp_server ./mcp_server
COPY evil_mcp ./evil_mcp
COPY evals ./evals
COPY agent ./agent
COPY openapi.yaml SPEC.md DIRECTION_LOG.md ./
COPY --from=ui /ui/dist ./ui/dist

RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p "${TRUSTGATE_DATA_DIR}" /app/var /app/evals \
    && chown -R appuser:appuser /app/var /app/evals "${TRUSTGATE_DATA_DIR}"

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8000') + '/health', timeout=3)"]

# Only expose this port behind a trusted proxy that overwrites forwarding headers.
CMD ["sh", "-c", "exec uvicorn api.main:app --host 0.0.0.0 --port \"${PORT:-8000}\" --proxy-headers --forwarded-allow-ips=\"*\""]
