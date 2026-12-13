#!/usr/bin/env bash
# Install daemon-agent on a Linux host with systemd.
#
#   sudo ./install.sh --server https://daemon.example.com \
#       --enroll-token "$TOKEN" --operator-key "$PUBKEY" [--profile hangar|watch]
#
# What it does, in order:
#   1. creates the unprivileged system user `daemon-agent`
#   2. installs the binary to /usr/local/bin/daemon-agent (root-owned)
#   3. pins the operator public key in /etc/daemon-agent/operator-keys.json
#      (root:daemon-agent 0640) BEFORE the agent ever talks to the server
#   4. enrolls once as the daemon-agent user (identity in /var/lib/daemon-agent)
#   5. installs and starts the hardened systemd unit
#
# Re-running is safe: an enrolled host is not re-enrolled, and an already
# pinned key is not added twice. Secrets can be passed as environment variables
# (DAEMON_ENROLL_TOKEN, DAEMON_OPERATOR_KEY) to keep them out of `ps`.
set -euo pipefail

BIN=/usr/local/bin/daemon-agent
ETC=/etc/daemon-agent
KEYS="$ETC/operator-keys.json"
STATE_DIR=/var/lib/daemon-agent
UNIT=/etc/systemd/system/daemon-agent.service
DROPIN_DIR=/etc/systemd/system/daemon-agent.service.d
USER_NAME=daemon-agent

server="${DAEMON_SERVER:-}"
enroll_token="${DAEMON_ENROLL_TOKEN:-}"
operator_key="${DAEMON_OPERATOR_KEY:-}"
profile=hangar
binary=""
skip_service=0
assume_yes=0

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
  cat <<'EOF'
Options:
  --server URL          daemon-server URL (https)
  --enroll-token TOKEN  enrollment token (first install only)
  --operator-key KEY    operator ed25519 public key (base64) to pin
  --profile NAME        hangar (default) or watch (adds log-reading groups)
  --binary PATH         daemon-agent binary to install (default: ./daemon-agent)
  --skip-service        do not install the systemd unit (containers, tests)
  --yes                 do not ask for confirmation before adding groups
  --print-unit          print the systemd unit and exit
EOF
}

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

print_unit() {
  cat <<'EOF'
[Unit]
Description=daemon agent (read-only host monitoring)
Documentation=https://github.com/join-way/daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=daemon-agent
Group=daemon-agent
ExecStart=/usr/local/bin/daemon-agent run
Restart=on-failure
RestartSec=10s
# Exit code 3: the server rejected the agent token. Restarting will not help;
# a human must re-enroll the host.
RestartPreventExitStatus=3

# Identity lives here; systemd creates it owned by daemon-agent, mode 0700.
StateDirectory=daemon-agent
StateDirectoryMode=0700
UMask=0077

# Hardening. Check with: systemd-analyze security daemon-agent
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
KeyringMode=private
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @mount @debug @cpu-emulation @obsolete @raw-io @reboot @swap
# Refuse, do not kill: the Go runtime copes with EPERM.
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) server="$2"; shift 2 ;;
    --enroll-token) enroll_token="$2"; shift 2 ;;
    --operator-key) operator_key="$2"; shift 2 ;;
    --profile) profile="$2"; shift 2 ;;
    --binary) binary="$2"; shift 2 ;;
    --skip-service) skip_service=1; shift ;;
    --yes|-y) assume_yes=1; shift ;;
    --print-unit) print_unit; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || die "run as root (sudo): pinned keys and the service unit are root-owned"
[[ "$(uname -s)" == "Linux" ]] || die "daemon-agent runs on Linux only"
case "$profile" in hangar|watch) ;; full) die "the 'full' profile (privileged helper) arrives in a later release" ;; *) die "unknown profile: $profile" ;; esac
if [[ $skip_service -eq 0 ]] && ! command -v systemctl >/dev/null; then
  die "systemd not found; use --skip-service and run daemon-agent under your own supervisor"
fi

# --- 1. user --------------------------------------------------------------------
if ! id "$USER_NAME" >/dev/null 2>&1; then
  say "creating system user $USER_NAME"
  nologin="$(command -v nologin || echo /usr/sbin/nologin)"
  if command -v useradd >/dev/null; then
    useradd --system --no-create-home --home-dir "$STATE_DIR" --shell "$nologin" "$USER_NAME"
  else
    adduser -S -D -H -h "$STATE_DIR" -s "$nologin" "$USER_NAME"
  fi
fi

# --- 2. binary ------------------------------------------------------------------
binary="${binary:-./daemon-agent}"
[[ -f "$binary" ]] || die "agent binary not found at $binary (pass --binary PATH)"
"$binary" version >/dev/null 2>&1 || die "$binary does not run on this host (wrong architecture?)"
say "installing $BIN ($("$binary" version))"
install -o root -g root -m 0755 "$binary" "$BIN.new"
mv -f "$BIN.new" "$BIN"

# --- 3. operator key (pinned before any contact with the server) --------------
install -d -o root -g "$USER_NAME" -m 0750 "$ETC"
if [[ -n "$operator_key" ]]; then
  "$BIN" pin-key -keys "$KEYS" "$operator_key"
  chown root:"$USER_NAME" "$KEYS"
  chmod 0640 "$KEYS"
  say "check that this fingerprint matches the one printed by 'daemon-agent keygen'"
elif [[ ! -s "$KEYS" ]]; then
  warn "no --operator-key given: this host will refuse every task that changes it (read-only)."
  warn "to allow signed tasks later, run: sudo $BIN pin-key -keys $KEYS <PUBKEY>"
fi

# --- 4. enroll -------------------------------------------------------------------
install -d -o "$USER_NAME" -g "$USER_NAME" -m 0700 "$STATE_DIR"
run_as_agent() {
  if command -v setpriv >/dev/null; then
    setpriv --reuid="$USER_NAME" --regid="$USER_NAME" --init-groups -- "$@"
  else
    su -s /bin/sh "$USER_NAME" -c "$(printf '%q ' "$@")"
  fi
}
if [[ -s "$STATE_DIR/state.json" ]]; then
  say "already enrolled; keeping the existing identity"
  run_as_agent "$BIN" -once || die "the existing identity no longer works; see the error above"
else
  [[ -n "$server" ]] || die "--server is required for the first install"
  [[ -n "$enroll_token" ]] || die "--enroll-token (or DAEMON_ENROLL_TOKEN) is required for the first install"
  say "enrolling with $server"
  DAEMON_SERVER="$server" DAEMON_ENROLL_TOKEN="$enroll_token" run_as_agent "$BIN" -once
fi

# --- 5. service ------------------------------------------------------------------
if [[ $skip_service -eq 1 ]]; then
  say "skipping the systemd unit (--skip-service). Run: $BIN run (as $USER_NAME)"
  exit 0
fi
print_unit >"$UNIT"
chmod 0644 "$UNIT"

rm -f "$DROPIN_DIR/10-watch.conf"
if [[ "$profile" == "watch" ]]; then
  groups=()
  getent group systemd-journal >/dev/null && groups+=(systemd-journal)
  # Debian/Ubuntu keep /var/log/auth.log readable by adm. On RHEL-family hosts
  # /var/log/secure is root-only, so adm would grant nothing useful there.
  if getent group adm >/dev/null && [[ -e /var/log/auth.log ]]; then groups+=(adm); fi
  if [[ ${#groups[@]} -eq 0 ]]; then
    warn "watch profile: no systemd-journal or adm group on this host; login monitoring will show as unavailable"
  else
    say "watch profile adds $USER_NAME to: ${groups[*]}"
    echo "    These groups can read ALL system logs, not only login events. The agent parses"
    echo "    them on this host and sends only structured events (user, source IP, result, time)."
    if [[ $assume_yes -eq 0 ]]; then
      read -r -p "    Continue? [y/N] " answer
      [[ "$answer" == [yY]* ]] || die "aborted"
    fi
    install -d -m 0755 "$DROPIN_DIR"
    printf '[Service]\nSupplementaryGroups=%s\n' "${groups[*]}" >"$DROPIN_DIR/10-watch.conf"
  fi
fi

systemctl daemon-reload
systemctl enable --now daemon-agent.service
systemctl restart daemon-agent.service
say "daemon-agent is running. Logs: journalctl -u daemon-agent -f"
