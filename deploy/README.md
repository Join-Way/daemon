# Deploying daemon

This guide covers the most common setup: one product on one VPS, one domain,
Caddy for HTTPS and Telegram for alerts. You do not need to create a client or
a project anywhere.

You need:

- a Linux VPS with Docker (Compose v2) and ports 80 and 443 open;
- a DNS name such as `monitor.example.com` with an `A` record (and `AAAA`, if
  the host has IPv6) pointing at the control plane;
- [Caddy](https://caddyserver.com/docs/install) installed on that host.

Read [Do not monitor a host only from itself](#do-not-monitor-a-host-only-from-itself)
before you pick where the control plane runs.

## 1. Control plane: one binary + PostgreSQL

Get the repository (or just `deploy/docker-compose.yml` and
`deploy/.env.example`) onto the host, then:

```sh
cp deploy/.env.example deploy/.env      # fill in three secrets
chmod 600 deploy/.env
docker compose -f deploy/docker-compose.yml up -d
curl http://127.0.0.1:8080/healthz      # {"status":"ok"}
```

Generate each secret separately with `openssl rand -hex 32`. Hex is safe inside
the database URL that compose builds from `POSTGRES_PASSWORD`.

This runs the released image `ghcr.io/join-way/daemon-server`. Set
`DAEMON_VERSION` in `deploy/.env` to pin a release (for example `0.1.0`);
upgrade by changing it and running `docker compose … pull && docker compose … up -d`.
While the package is private, run `docker login ghcr.io` first with a token
that has the `read:packages` scope. To build the image from a checkout instead:

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.build.yml up -d --build
```

The image is signed. To check it before running it:

```sh
cosign verify ghcr.io/join-way/daemon-server:0.1.0 \
    --certificate-identity-regexp '^https://github\.com/Join-Way/daemon/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The server applies database migrations on every start
(`DAEMON_AUTO_MIGRATE=false` to turn that off and run
`docker compose run --rm server migrate up` yourself) and serves the web UI at
`/`, the API spec at `/openapi.yaml` and interactive API docs at `/docs`
(`DAEMON_API_DOCS=false` hides them).

Without Docker, run the `daemon-server` release binary with the same
`DAEMON_*` variables and `DAEMON_DATABASE_URL` pointing at your PostgreSQL.

### HTTPS with Caddy

The server listens on `127.0.0.1:8080` only. Add this to
`/etc/caddy/Caddyfile` and run `sudo systemctl reload caddy`:

```
monitor.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Caddy gets and renews the certificate itself. Open
`https://monitor.example.com` and sign in with `DAEMON_ADMIN_TOKEN`. Then
[protect the dashboard](#protect-the-dashboard).

## 2. Operator key, once per operator, on your own machine

```sh
daemon-agent keygen -out ~/.config/daemon/operator.key
```

This prints the public key and its fingerprint. The private key never goes to
a server. Hosts pin the public key at install time. Without a pinned key a
host stays read-only for good. See [ADR-0001](../docs/adr/0001-architecture.md).

## 3. Agent, on each server

Each [release](https://github.com/Join-Way/daemon/releases) has
`daemon-agent_<version>_linux_<amd64|arm64>.tar.gz` with the binary and
`install.sh`, plus `checksums.txt` and its cosign signature. Download the
archive for the host's architecture, `checksums.txt` and
`checksums.txt.sigstore.json`, then check them before installing:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
    --certificate-identity-regexp '^https://github\.com/Join-Way/daemon/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
tar xzf daemon-agent_*_linux_amd64.tar.gz
```

Then, on the host:

```sh
sudo DAEMON_ENROLL_TOKEN=… DAEMON_OPERATOR_KEY=… ./install.sh \
    --server https://monitor.example.com --binary ./daemon-agent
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
