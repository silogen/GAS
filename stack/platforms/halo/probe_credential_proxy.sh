#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# probe_credential_proxy.sh — the credential proxy's account separation without a
# GitHub App (needs sudo, after install_service_accounts.sh). Runs the proxy code
# as gas-cred with the account, groups, socket directory and hardening of
# gas-cred.service, a throwaway key, a made-up token and a pretend GitHub
# (scripts/credential_proxy_check_server.mjs), then checks what gas (the
# gateway's account) and the desk user can reach. Not checked: GitHub minting a
# token for a real App. Leaves the gas-cred account and the ticket socket's
# group (gas-ticket-socket: gas-cred and gas), as the installer makes them with
# an App, and nothing else; never contacts GitHub. Exit 1 on any FAIL.
#
#   sudo [CHECK_PORT=13411] bash /opt/gas/stack/platforms/halo/probe_credential_proxy.sh
set -uo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
DESK="${SUDO_USER:-}"
[ -n "$DESK" ] && [ "$DESK" != root ] || { echo "run it with sudo from the desk user's shell" >&2; exit 2; }
OPT=/opt/gas NODE=/opt/gas/bin/node UNIT=gas-cred-check
DIR=/run/gas-cred-check SOCK=/run/gas-cred-check/ticket.sock PORT="${CHECK_PORT:-13411}"
SERVER="$OPT/stack/scripts/credential_proxy_server.mjs" CHECK="$OPT/stack/scripts/credential_proxy_check_server.mjs"
id gas >/dev/null 2>&1 && [ -x "$NODE" ] && [ -f "$CHECK" ] \
  || { echo "install the services first (install_service_accounts.sh)" >&2; exit 2; }
if held="$(ss -ltnH "sport = :$PORT" 2>/dev/null)" && [ -n "$held" ]; then
  echo "port $PORT is in use; pick another with CHECK_PORT" >&2; exit 2
fi

pass=0 fail=0
ok(){ pass=$((pass + 1)); printf 'PASS  %s\n' "$*"; }
bad(){ fail=$((fail + 1)); printf 'FAIL  %s\n' "$*"; }
as(){ local who="$1"; shift; ( cd / && runuser -u "$who" -- "$@" ); }
denied(){ local what="$1" who="$2"; shift 2; if as "$who" "$@" >/dev/null 2>&1; then bad "$what"; else ok "$what"; fi; }
HOP="http://127.0.0.1:$PORT/tls/github.com/check/check.git/info/refs?service=git-receive-pack"
CONNECT='const s = require("net").connect(process.argv[1]); s.on("connect", () => process.exit(0)); s.on("error", () => process.exit(1));'

echo "== setting up =="
id gas-cred >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin gas-cred
getent group gas-ticket-socket >/dev/null || groupadd --system gas-ticket-socket
usermod -aG gas-ticket-socket gas-cred
usermod -aG gas-ticket-socket gas
# Earlier installs handed the ticket socket to gas's own group.
gpasswd -d gas-cred gas >/dev/null 2>&1 || true
GW_UID="$(id -u gas)" TICKET_GID="$(getent group gas-ticket-socket | cut -d: -f3)"
systemctl stop "$UNIT" 2>/dev/null; systemctl reset-failed "$UNIT" 2>/dev/null
KEYDIR="$(mktemp -d /run/gas-cred-check-key.XXXXXX)"
cleanup(){ systemctl stop "$UNIT" 2>/dev/null; systemctl reset-failed "$UNIT" 2>/dev/null; rm -rf "$KEYDIR"; }
trap cleanup EXIT
chmod 0711 "$KEYDIR"
(umask 077; "$NODE" -e 'const { generateKeyPairSync } = require("crypto");
  process.stdout.write(generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs1", format: "pem" }));' > "$KEYDIR/app.pem")
chown gas-cred:gas-cred "$KEYDIR/app.pem"
systemd-run --quiet --unit="$UNIT" \
  -p User=gas-cred -p Group=gas-cred -p RuntimeDirectory=gas-cred-check -p RuntimeDirectoryMode=0711 \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes -p UMask=0077 \
  -p LimitCORE=0 -p CapabilityBoundingSet= -p LockPersonality=yes -p ProtectKernelModules=yes \
  -p ProtectControlGroups=yes -p RestrictSUIDSGID=yes \
  --setenv=GAS_LAYOUT=system --setenv=GATEWAY_UID="$GW_UID" \
  --setenv=CREDENTIAL_TICKET_SOCK="$SOCK" --setenv=CREDENTIAL_TICKET_GID="$TICKET_GID" \
  --setenv=CREDENTIAL_PROXY_PORT="$PORT" --setenv=GITHUB_APP_PRIVATE_KEY_FILE="$KEYDIR/app.pem" \
  "$NODE" "$CHECK" || { echo "systemd-run failed" >&2; exit 1; }
for _ in $(seq 1 50); do
  [ -S "$SOCK" ] && break
  systemctl is-active --quiet "$UNIT" || break
  sleep 0.2
done
if [ ! -S "$SOCK" ]; then
  echo "the check proxy did not come up:" >&2
  journalctl -u "$UNIT" -n 20 --no-pager >&2
  exit 1
fi
pid="$(systemctl show -p MainPID --value "$UNIT")"
echo "proxy pid $pid, ticket socket $SOCK, git hop 127.0.0.1:$PORT"

echo "== the proxy =="
[ "$(ps -o user= -p "$pid" | tr -d ' ')" = gas-cred ] && ok "it runs as gas-cred" || bad "it runs as $(ps -o user= -p "$pid")"
members="$(getent group gas-ticket-socket | cut -d: -f4 | tr ',' '\n' | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//')"
[ "$members" = "gas gas-cred" ] && ok "the ticket socket's group holds gas-cred and gas only" || bad "gas-ticket-socket holds $members"
if id -nG gas | tr ' ' '\n' | grep -qx gas-cred; then bad "gas is in group gas-cred"
else ok "gas is not in group gas-cred"; fi
sock="$(stat -c '%U %G %a' "$SOCK")"
[ "$sock" = "gas-cred gas-ticket-socket 660" ] && ok "its ticket socket is gas-cred's, open to group gas-ticket-socket only" \
  || bad "its ticket socket is $sock"
key="$(stat -c '%U %a' "$KEYDIR/app.pem")"
[ "$key" = "gas-cred 600" ] && ok "its key is gas-cred's alone (0600)" || bad "its key is $key"

echo "== gas, the gateway's account =="
ticket="$(as gas "$NODE" --input-type=module -e "import { issueTicketHttp } from '$OPT/stack/shared/credential_proxy.js';
  const t = await issueTicketHttp('$SOCK', 'cred://github'); console.log(t.ticket ?? '');" 2>/dev/null)"
[[ "$ticket" == tkt_* ]] && ok "gas gets a ticket" || bad "gas got no ticket"
code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' -u "x-access-token:$ticket" "$HOP")"
[ "$code" = 200 ] && ok "the hop swaps gas's ticket for the token (the pretend GitHub saw it)" \
  || bad "the hop answered gas's ticket with $code"
denied "gas cannot read the key" gas head -c1 "$KEYDIR/app.pem"
denied "gas cannot read the proxy's environment" gas head -c1 "/proc/$pid/environ"
denied "gas cannot read the proxy's memory map (no ptrace)" gas head -c1 "/proc/$pid/maps"
denied "gas cannot signal the proxy" gas kill -0 "$pid"

echo "== $DESK, the desk user =="
denied "$DESK cannot connect to the ticket socket" "$DESK" "$NODE" -e "$CONNECT" "$SOCK"
denied "$DESK cannot read the key" "$DESK" head -c1 "$KEYDIR/app.pem"
denied "$DESK cannot read the proxy's environment" "$DESK" head -c1 "/proc/$pid/environ"
denied "$DESK cannot read the proxy's memory map (no ptrace)" "$DESK" head -c1 "/proc/$pid/maps"
denied "$DESK cannot signal the proxy" "$DESK" kill -0 "$pid"
code="$(as "$DESK" curl -s -m 5 -o /dev/null -w '%{http_code}' -u x-access-token:tkt_made_up "$HOP")"
[ "$code" = 401 ] && ok "the hop refuses a made-up ticket" || bad "the hop answered a made-up ticket with $code"

echo "== the real proxy script refuses =="
refusal(){ # <account> <ticket group> <socket>: run credential_proxy_server.mjs, print its exit code and output
  local out rc
  out="$(cd / && timeout 10 runuser -u "$1" -- env GAS_LAYOUT=system GATEWAY_UID="$GW_UID" \
    CREDENTIAL_TICKET_SOCK="$3" CREDENTIAL_TICKET_GID="$2" GITHUB_APP_PRIVATE_KEY_FILE="$KEYDIR/app.pem" \
    "$NODE" "$SERVER" 2>&1)"
  rc=$?
  printf '%s %s' "$rc" "$out"
}
out="$(refusal gas "$TICKET_GID" "$DIR/as-gas.sock")"
[[ "$out" == "2 "*"refusing to run as the gateway's uid"* ]] && ok "it will not run as gas" || bad "as gas: $out"
out="$(refusal gas-cred "$(id -g "$DESK")" "$DIR/wide.sock")"
[[ "$out" == "2 "*"could ask for tickets"* ]] && ok "it refuses a ticket group $DESK is in" || bad "with $DESK's group: $out"
if shared="$(getent group gas-helper-socket | cut -d: -f3)" && [ -n "$shared" ]; then
  out="$(refusal gas-cred "$shared" "$DIR/shared.sock")"
  [[ "$out" == "2 "*"gas-sandbox is in group gas-helper-socket, so it could ask for tickets"* ]] \
    && ok "it refuses a ticket group another service is in (the helper socket's)" || bad "with the helper socket's group: $out"
fi
out="$(refusal gas-cred "$TICKET_GID" "$DIR/real.sock")"
[[ "$out" == "1 "*"github_app_config"* ]] && ok "as gas-cred it passes its layout checks, then stops before listening: no App" \
  || bad "as gas-cred without an App: $out"

echo
echo "$pass passed, $fail failed"
echo "Not checked here: GitHub minting a token for a real App."
[ "$fail" = 0 ]
