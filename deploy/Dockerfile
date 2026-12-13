# daemon-server image: builds the web UI, then serves it from the FastAPI app.
# Build from the repository root:  docker build -f deploy/Dockerfile .

# --- web: static SPA build ------------------------------------------------------
FROM node:24-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# --- server: Python app with locked dependencies ---------------------------------
FROM python:3.13-slim AS server
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY server/pyproject.toml server/uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY server/app ./app
COPY server/migrations ./migrations
COPY server/alembic.ini ./
COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY --from=web /src/web/dist ./static

RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin daemon-server \
    && chmod 0755 /usr/local/bin/docker-entrypoint.sh

ENV PATH="/app/.venv/bin:$PATH" \
    DAEMON_STATIC_DIR=/app/static

USER daemon-server
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
