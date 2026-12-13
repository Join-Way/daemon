# Deploying daemon

## 1. Control plane: one binary + PostgreSQL

```sh
cp deploy/.env.example deploy/.env      # fill in three secrets: openssl rand -base64 32
docker compose -f deploy/docker-compose.yml up -d --build
curl http://127.0.0.1:8080/healthz      # {"status":"ok"}
```

The server applies database migrations on every start
(`DAEMON_AUTO_MIGRATE=false` to turn that off and run
`docker compose run --rm server migrate up` yourself) and serves the web UI at
`/`, the API spec at `/openapi.yaml` and interactive API docs at `/docs`
(`DAEMON_API_DOCS=false` hides them). It listens on `127.0.0.1:8080`. Publish
it through the HTTPS reverse proxy you already run, for example with Caddy:

```
daemon.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Sign in to the dashboard with `DAEMON_ADMIN_TOKEN`.

Without Docker, run the `daemon-server` release binary with the same
`DAEMON_*` variables and `DAEMON_DATABASE_URL` pointing at your PostgreSQL.

### Upgrading from the Python server

Pull, then `docker compose up -d --build` as usual. On first start the Go
server takes over the existing database in one transaction: data, agents and
their tokens are kept, and enrolled agents keep working without
re-enrollment. The database must be at the last Python migration; if it is
not, the server refuses to start and says so (nothing is changed).

Two things to check:

- The container port is now 8080 and the compose file publishes
  `127.0.0.1:8080`. Either point the reverse proxy there or set
  `DAEMON_BIND=127.0.0.1:8000` in `deploy/.env`.
- `DAEMON_FORWARDED_ALLOW_IPS` is gone; you can remove it from `.env`.

Details: [ADR-0003](../docs/adr/0003-go-server.md).

## 2. Operator key, once per operator, on your own machine

```sh
daemon-agent keygen -out ~/.config/daemon/operator.key
```

This prints the public key and its fingerprint. The private key never goes to
a server. Hosts pin the public key at install time. Without a pinned key a
host stays read-only for good. See [ADR-0001](../docs/adr/0001-architecture.md).

## 3. Agent, on each server

Copy the `daemon-agent` binary for the host's architecture and
`deploy/install.sh` to the host, then run:

```sh
sudo DAEMON_ENROLL_TOKEN=… DAEMON_OPERATOR_KEY=… ./install.sh \
    --server https://daemon.example.com --binary ./daemon-agent
```

Check that the printed fingerprint matches the one from `keygen`. The server
should appear in the dashboard within a few seconds.

Install profiles (`--profile`):

| Profile | Adds | Use it for |
|---|---|---|
| `hangar` (default, the only one for now) | nothing | metrics, packages, liveness |

A `watch` profile (log-reading groups for login monitoring) arrives with the
Дежурный module; the installer refuses it until then.

Useful commands:

```sh
journalctl -u daemon-agent -f              # logs
sudo -u daemon-agent daemon-agent -once    # one heartbeat now, prints errors
systemd-analyze security daemon-agent      # hardening score (≈1.4)
./install.sh --print-unit                  # the unit the installer writes
```

If the server rejects the agent token, the agent exits with code 3 and
systemd stops restarting it. To re-enroll, remove
`/var/lib/daemon-agent/state.json` and run the installer again with an
enrollment token.

## What the agent can access

See [docs/threat-model.md](../docs/threat-model.md).
