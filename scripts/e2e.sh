#!/usr/bin/env bash
# End-to-end check: the daemon-server binary + PostgreSQL + `daemon-agent -once`.
# The agent must show up in GET /api/v1/agents as online, with its inventory.
#
# Needs: a reachable PostgreSQL in DAEMON_DATABASE_URL, Go, curl and python3
# (for JSON assertions only; set PYTHON to override).
#   DAEMON_DATABASE_URL=postgresql://daemon:daemon@localhost:5432/daemon_e2e scripts/e2e.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
port="${E2E_PORT:-8765}"
server="http://127.0.0.1:${port}"
work="$(mktemp -d)"
server_pid=""
py="${PYTHON:-python3}"
exe=""
if [[ "$(go env GOOS)" == "windows" ]]; then exe=".exe"; fi

stamp="$(date +%s)"
export DAEMON_ENROLL_TOKEN="e2e-enroll-token-${stamp}-xxxxxxxx"
export DAEMON_ADMIN_TOKEN="e2e-admin-token-${stamp}-xxxxxxxxx"
: "${DAEMON_DATABASE_URL:?set DAEMON_DATABASE_URL}"

cleanup() {
  if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

echo "--- build agent and server"
(cd "$root/agent" && go build -o "$work/daemon-agent$exe" ./cmd/daemon-agent)
(cd "$root/server" && go build -o "$work/daemon-server$exe" ./cmd/daemon-server)

echo "--- migrate and start server"
"$work/daemon-server$exe" migrate up
DAEMON_LISTEN_ADDR="127.0.0.1:${port}" DAEMON_AUTO_MIGRATE=false "$work/daemon-server$exe" serve \
  >"$work/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 50); do
  if curl -fsS "$server/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.2
done
curl -fsS "$server/healthz" >/dev/null || { cat "$work/server.log"; exit 1; }

echo "--- agent -once"
"$work/daemon-agent$exe" -once -server "$server" -enroll-token "$DAEMON_ENROLL_TOKEN" \
  -state "$work/state.json" -operator-keys "$work/operator-keys.json"

echo "--- second run reuses the identity (no enroll token)"
DAEMON_ENROLL_TOKEN="" "$work/daemon-agent$exe" -once \
  -state "$work/state.json" -operator-keys "$work/operator-keys.json"

echo "--- agent is listed"
agent_id="$(sed -n 's/.*"agent_id": *"\([^"]*\)".*/\1/p' "$work/state.json")"
[[ -n "$agent_id" ]] || { echo "no agent_id in state.json"; exit 1; }
curl -fsS -H "Authorization: Bearer $DAEMON_ADMIN_TOKEN" "$server/api/v1/agents" >"$work/agents.json"
"$py" - "$work/agents.json" "$agent_id" <<'PY'
import json, os, sys
agents = json.load(open(sys.argv[1]))["agents"]
match = [a for a in agents if a["id"] == sys.argv[2]]
assert match, f"agent {sys.argv[2]} not in {[a['id'] for a in agents]}"
a = match[0]
assert a["status"] == "online", a
assert a["last_metrics"] is not None, a
assert a["capabilities"].get("helper") is False, a
if os.environ.get("E2E_EXPECT_PACKAGES") == "1":
    assert (a["package_count"] or 0) > 0, f"no package inventory: {a}"
print(f"OK: {a['hostname']} online, os={a['os']!r}, packages={a['package_count']}, "
      f"caps={a['capabilities']}")
PY

echo "--- wrong admin token is refused"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${DAEMON_ADMIN_TOKEN}-wrong" "$server/api/v1/agents")"
[[ "$code" == "401" ]] || { echo "expected 401, got $code"; exit 1; }

echo "--- the spec is served"
grep -q "operationId: heartbeat" <<<"$(curl -fsS "$server/openapi.yaml")"

echo "e2e passed"
