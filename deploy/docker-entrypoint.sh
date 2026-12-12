#!/bin/sh
# Apply migrations, then serve. Migrations are idempotent, so restarts are safe.
set -eu
alembic upgrade head
exec uvicorn app.main:create_app --factory \
    --host 0.0.0.0 --port 8000 \
    --proxy-headers --forwarded-allow-ips "${DAEMON_FORWARDED_ALLOW_IPS:-127.0.0.1}" \
    "$@"
