#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# probe_service_accounts.sh — run as the desk user (not root) once
# install_service_accounts.sh has the services up. Everything a process running
# as the desk user must not reach (with a GitHub App installed, also the App key
# and the credential proxy's tickets), then what it still needs. Exit 1 on any FAIL.
#
#   [GAS_PORT=13400] bash stack/platforms/halo/probe_service_accounts.sh
#
# With --harness vm the gateway serves only /run/gas-channel/http.sock, for gas
# and gas-sandbox: then the desk user must not reach it, and no TCP port either;
# the session door's answer below is what shows the gateway up.
set -uo pipefail
# shellcheck source=service_env.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/service_env.sh"

[ "$(id -u)" != 0 ] || { echo "run as the desk user, not root" >&2; exit 2; }
PORT="${GAS_PORT:-13400}"
CHANNEL=/run/gas-channel
VM=0
[ -d "$CHANNEL" ] && VM=1
pass=0 fail=0
ok(){ pass=$((pass + 1)); printf 'PASS  %s\n' "$*"; }
bad(){ fail=$((fail + 1)); printf 'FAIL  %s\n' "$*"; }
denied(){ local what="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$what"; else ok "$what"; fi; }
allowed(){ local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }
if command -v python3 >/dev/null; then
  connect(){ python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(2); s.connect(sys.argv[1])' "$1"; }
elif command -v node >/dev/null; then
  connect(){ node -e 'const s=require("net").connect(process.argv[1]);s.on("connect",()=>process.exit(0));s.on("error",()=>process.exit(1))' "$1"; }
else
  connect(){ return 2; }
fi

echo "== files =="
for f in /var/lib/gas-broker/audit.db /var/lib/gas-broker/audit.db-wal /var/lib/gas/audit.wallet.json \
         /etc/gas/gateway.env /etc/gas/broker.env /etc/gas/ledger-key.auth /etc/gas/defenseclaw.token /etc/gas/github-app.pem; do
  denied "cannot read $f" head -c1 "$f"
done
for d in /var/lib/gas-broker /var/lib/gas /var/lib/gas/audit.state /var/lib/gas-sandbox /var/lib/gas-policy; do
  denied "cannot list $d" ls "$d"
done
for d in /opt/gas/bin /opt/gas/stack/gateway /opt/gas/stack/shared /opt/gas/stack/platforms/halo /etc/gas /var/lib/gas-audit; do
  denied "cannot create a file in $d" touch "$d/.probe-$$"
done
denied "cannot change the gateway's code" sh -c ': >> /opt/gas/stack/gateway/unified_server.js'
denied "cannot change a policy" sh -c ': >> /opt/gas/stack/platforms/halo/axis-policy-readonly.yaml'
denied "cannot change a policy pin" sh -c ': >> /opt/gas/stack/platforms/halo/axis-policy-readonly.digest'
denied "cannot replace Node" sh -c ': >> /opt/gas/bin/node'

echo "== sockets =="
if ! command -v python3 >/dev/null && ! command -v node >/dev/null; then
  bad "no python3 or node here to try the sockets with"
else
  denied "cannot connect to the sandbox helper" connect /run/gas-sandbox/helper.sock
  for s in gateway helper proxy; do
    denied "cannot connect to the broker's $s socket" connect "/run/gas-broker/$s.sock"
  done
  [ ! -S /run/gas-approver/gateway.sock ] || denied "cannot connect to the approver's gateway socket" connect /run/gas-approver/gateway.sock
  [ ! -S /run/gas-cred/ticket.sock ] || denied "cannot connect to the credential proxy's ticket socket" connect /run/gas-cred/ticket.sock
  [ "$VM" = 0 ] || denied "cannot connect to the gateway's channel socket" connect "$CHANNEL/http.sock"
fi

echo "== processes =="
running=0
for user in gas gas-broker gas-sandbox gas-policy gas-approver gas-cred; do
  for pid in $(pgrep -u "$user" 2>/dev/null); do
    running=1
    name="$user/$(cat "/proc/$pid/comm" 2>/dev/null || echo "?") ($pid)"
    denied "cannot read the environment of $name" head -c1 "/proc/$pid/environ"
    denied "cannot list the open files of $name" ls "/proc/$pid/fd"
    denied "cannot read the memory map of $name (no ptrace)" head -c1 "/proc/$pid/maps"
    denied "cannot signal $name" kill -0 "$pid"
  done
done
if [ "$running" = 1 ]; then
  ok "the services run under their own accounts"
  gw="$(pgrep -f '/opt/gas/stack/gateway/unified_server.js' | head -1)"
  if [ -n "$gw" ] && [ "$(ps -o user= -p "$gw" | tr -d ' ')" = gas ]; then ok "the gateway runs as gas from /opt/gas"
  else bad "no gateway running as gas from /opt/gas"; fi
elif systemctl is-active --quiet gas-gateway.service; then
  ok "the services run, and /proc hides their processes from $(id -un) (hidepid)"
else
  bad "gas-gateway.service is not running"
fi
if pgrep -u "$(id -un)" -f firecracker >/dev/null 2>&1; then bad "a Firecracker VMM runs as $(id -un)"
else ok "no Firecracker VMM runs as $(id -un)"; fi

echo "== broker =="
broker_pid="$(pgrep -f '/opt/gas/stack/broker/brokerd.mjs' | head -1)"
if [ -n "$broker_pid" ]; then
  [ "$(ps -o user= -p "$broker_pid" | tr -d ' ')" = gas-broker ] && ok "the broker runs as gas-broker from /opt/gas" \
    || bad "the broker runs as $(ps -o user= -p "$broker_pid")"
elif systemctl is-active --quiet gas-broker.service; then ok "gas-broker.service runs (its process is hidden from $(id -un))"
else bad "gas-broker.service is not running"; fi
ledger_dir="$(stat -c '%U %a' /var/lib/gas-broker 2>/dev/null)"
[ "$ledger_dir" = "gas-broker 700" ] && ok "the ledger's directory is gas-broker's alone (0700)" || bad "the ledger's directory is ${ledger_dir:-missing}"
key="$(stat -c '%U %a' /etc/gas/ledger-key.auth 2>/dev/null)"
[ "$key" = "gas-broker 600" ] && ok "the ledger key's auth file is gas-broker's alone (0600)" || bad "the ledger key's auth file is ${key:-missing}"
for pair in gateway:gas-broker-gateway helper:gas-broker-helper proxy:gas-broker-proxy approver:gas-broker-approver; do
  s="${pair%%:*}" g="${pair#*:}"
  got="$(stat -c '%U %G %a' "/run/gas-broker/$s.sock" 2>/dev/null)"
  [ "$got" = "gas-broker $g 660" ] && ok "the broker's $s socket is gas-broker's, open to group $g only" || bad "the broker's $s socket is ${got:-missing}"
done
tpm_group="$(stat -c %G /dev/tpmrm0 2>/dev/null)"
if [ -n "$tpm_group" ] && id -nG gas | tr ' ' '\n' | grep -qx "$tpm_group"; then bad "gas is in $tpm_group and can use the TPM key"
else ok "gas, the gateway's account, cannot open the TPM"; fi

echo "== socket groups =="
members(){ getent group "$1" | cut -d: -f4 | tr ',' '\n' | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//'; }
expect_group(){ local g="$1" want; want="$(printf '%s\n' "${@:2}" | sort | tr '\n' ' ' | sed 's/ $//')"
  [ "$(members "$g")" = "$want" ] && ok "group $g holds only $want" || bad "group $g holds $(members "$g"), want $want"; }
expect_group gas-helper-socket gas gas-sandbox
expect_group gas-broker-gateway gas gas-broker
expect_group gas-broker-helper gas-broker gas-sandbox
CRED_UNIT=/etc/systemd/system/gas-cred.service
cred_sets(){ [ -e "$CRED_UNIT" ] && grep -q "^Environment=$1=" "$CRED_UNIT"; }
if [ -e "$CRED_UNIT" ]; then
  expect_group gas-broker-proxy gas-broker gas-cred
  expect_group gas-ticket-socket gas gas-cred
else
  expect_group gas-broker-proxy gas-broker
fi
if [ -e /etc/systemd/system/gas-approver.service ]; then
  expect_group gas-broker-approver gas-approver gas-broker
else
  expect_group gas-broker-approver gas-broker
fi
[ "$VM" = 0 ] || expect_group gas-channel-socket gas gas-sandbox
# gas-session holds gas and every desk user, and gas-approver when the
# approver serves its requester socket to that group (install_approver.sh).
# An install from before desk-users held gas and the one account running this probe.
session_gid="$(getent group gas-session | cut -d: -f3)"
session_also=()
approver_unit=/etc/systemd/system/gas-approver.service
[ -z "$session_gid" ] \
  || ! grep -qx "Environment=APPROVER_REQUESTER_SOCKET=/run/gas-approver/requester.sock" "$approver_unit" 2>/dev/null \
  || ! grep -qx "Environment=APPROVER_REQUESTER_GID=$session_gid" "$approver_unit" 2>/dev/null \
  || session_also=(gas-approver)
if [ -r /etc/gas/desk-users ]; then
  mapfile -t desks < <(desk_users_in /etc/gas/desk-users)
  if [ "${#desks[@]}" -gt 0 ]; then ok "desk users: ${desks[*]}"; else bad "/etc/gas/desk-users names no desk user"; fi
  expect_group gas-session gas ${session_also[@]+"${session_also[@]}"} "${desks[@]}"
  if printf '%s\n' "${desks[@]}" | grep -qx "$(id -un)"; then ok "$(id -un) is a desk user"; else bad "$(id -un) is not listed in /etc/gas/desk-users"; fi
  ! cred_sets CREDENTIAL_SIGNIN_SOCK || expect_group gas-signin gas-cred "${desks[@]}"
else
  expect_group gas-session gas ${session_also[@]+"${session_also[@]}"} "$(id -un)"
  ! cred_sets CREDENTIAL_SIGNIN_SOCK || expect_group gas-signin gas-cred "$(id -un)"
fi
in_group=0
for g in gas gas-broker gas-sandbox gas-cred gas-helper-socket gas-broker-gateway gas-broker-helper gas-broker-proxy gas-broker-approver gas-ticket-socket gas-channel-socket; do
  if id -nG | tr ' ' '\n' | grep -qx "$g"; then bad "$(id -un) is in group $g, so it could reach a GAS socket or file"; in_group=1; fi
done
[ "$in_group" = 1 ] || ok "$(id -un) is in no GAS service or socket group"

echo "== sandbox helper =="
helper_pid="$(pgrep -f '/opt/gas/bin/sandbox-helper --config' | head -1)"
if [ -n "$helper_pid" ]; then
  [ "$(ps -o user= -p "$helper_pid" | tr -d ' ')" = gas-sandbox ] && ok "the sandbox helper runs as gas-sandbox" \
    || bad "the sandbox helper runs as $(ps -o user= -p "$helper_pid")"
elif systemctl is-active --quiet gas-sandbox.service; then ok "gas-sandbox.service runs (its process is hidden from $(id -un))"
else bad "gas-sandbox.service is not running"; fi
helper_sock="$(stat -c '%U %G %a' /run/gas-sandbox/helper.sock 2>/dev/null)"
[ "$helper_sock" = "gas-sandbox gas-helper-socket 660" ] && ok "the helper socket is gas-sandbox's, open to group gas-helper-socket only" \
  || bad "the helper socket is ${helper_sock:-missing}"
if pgrep -u gas -f firecracker >/dev/null 2>&1; then bad "a Firecracker VMM runs as gas, the gateway's account"
else ok "no Firecracker VMM runs as gas, the gateway's account"; fi
kvm_group="$(stat -c %G /dev/kvm 2>/dev/null)"
if [ -n "$kvm_group" ] && id -nG gas | tr ' ' '\n' | grep -qx "$kvm_group"; then bad "gas is in $kvm_group and can open /dev/kvm"
else ok "gas, the gateway's account, cannot open /dev/kvm"; fi

if [ -e "$CRED_UNIT" ]; then
  echo "== credential proxy =="
  if cred_sets GITHUB_APP_PRIVATE_KEY_FILE; then
    key="$(stat -c '%U %a' /etc/gas/github-app.pem 2>/dev/null)"
    [ "$key" = "gas-cred 600" ] && ok "the App key is gas-cred's alone (0600)" || bad "the App key is ${key:-missing}"
  fi
  if id -nG gas 2>/dev/null | tr ' ' '\n' | grep -qx gas-cred; then bad "gas is in group gas-cred"
  else ok "gas, the gateway's account, is not in group gas-cred"; fi
  sock="$(stat -c '%U %G %a' /run/gas-cred/ticket.sock 2>/dev/null)"
  [ "$sock" = "gas-cred gas-ticket-socket 660" ] && ok "the ticket socket is gas-cred's, open to group gas-ticket-socket only" \
    || bad "the ticket socket is ${sock:-missing}"
  proxy_pid="$(pgrep -f '/opt/gas/stack/scripts/credential_proxy_server.mjs' | head -1)"
  if [ -n "$proxy_pid" ]; then
    [ "$(ps -o user= -p "$proxy_pid" | tr -d ' ')" = gas-cred ] && ok "the credential proxy runs as gas-cred from /opt/gas" \
      || bad "the credential proxy runs as $(ps -o user= -p "$proxy_pid")"
  elif systemctl is-active --quiet gas-cred.service; then ok "gas-cred.service runs (its process is hidden from $(id -un))"
  else bad "gas-cred.service is not running"; fi
  if cred_sets GITHUB_APP_PRIVATE_KEY_FILE; then
    cred_port="$(sed -n 's/^CREDENTIAL_PROXY_PORT=//p' /etc/gas/credential-proxy.env 2>/dev/null)"
    code="$(curl -s -m 3 -o /dev/null -w '%{http_code}' -u tkt_probe:x \
      "http://127.0.0.1:${cred_port:-13410}/tls/github.com/probe/probe.git/info/refs?service=git-receive-pack")"
    [ "$code" = 401 ] && ok "the git hop refuses a made-up ticket" || bad "the git hop answered a made-up ticket with ${code:-nothing}"
  fi
  if cred_sets CREDENTIAL_SIGNIN_SOCK; then
    sock="$(stat -c '%U %G %a' /run/gas-cred/signin.sock 2>/dev/null)"
    [ "$sock" = "gas-cred gas-signin 660" ] && ok "the sign-in socket is gas-cred's, open to group gas-signin" || bad "the sign-in socket is ${sock:-missing}"
    store="$(stat -c '%U %a' /var/lib/gas-cred 2>/dev/null)"
    [ "$store" = "gas-cred 700" ] && ok "people's tokens are gas-cred's alone (/var/lib/gas-cred, 0700)" || bad "/var/lib/gas-cred is ${store:-missing}"
    denied "cannot read people's tokens" cat /var/lib/gas-cred/person-tokens.json
    # --status signs nothing in: it shows what the uid the kernel names for this caller is signed in to.
    seen="$(/opt/gas/bin/node /opt/gas/stack/scripts/gas_signin.mjs --status 2>/dev/null | head -1)"
    [ "$seen" = "uid $(id -u):" ] && ok "the sign-in socket names this caller uid $(id -u), from the kernel" \
      || bad "the sign-in socket answered '${seen:-nothing}', not uid $(id -u)"
  fi
fi

echo "== session door =="
door=/run/gas-session/door.sock
got="$(stat -c '%U %G %a' "$door" 2>/dev/null)"
[ "$got" = "gas gas-session 660" ] && ok "the session door is gas's, open to group gas-session" || bad "the session door is ${got:-missing}"
helper="$(stat -c '%U %a' /opt/gas/bin/gas-peercred 2>/dev/null)"
[ "$helper" = "root 755" ] && ok "gas-peercred, which reads the door's caller, is root's" || bad "gas-peercred is ${helper:-missing}"
# GET /session starts nothing: it shows the session and who the kernel says asked.
seen="$(/opt/gas/bin/node /opt/gas/stack/scripts/session_door.mjs show --door "$door" 2>/dev/null \
  | /opt/gas/bin/node -e 'let s="";process.stdin.on("data",(c)=>(s+=c)).on("end",()=>{try{const v=JSON.parse(s);process.stdout.write(`${v.you.uid} ${v.you.user}`)}catch{}})')"
[ "$seen" = "$(id -u) $(id -un)" ] && ok "the session door names this caller uid $(id -u) ($(id -un)), from the kernel" \
  || bad "the session door named this caller '${seen:-nothing}', not uid $(id -u) ($(id -un))"

denied "cannot read the gateway's own /mcp token (a session's comes from the door)" head -c1 /etc/gas/mcp-token
id -nG | tr ' ' '\n' | grep -qx gas-users && bad "$(id -un) is still in gas-users (log in again after the install)" \
  || ok "$(id -un) is not in gas-users"

echo "== what the desk user still needs =="
if [ -e /var/lib/gas-audit/audit.db ]; then
  allowed "can read the ledger snapshot (gas-audit)" sh -c 'head -c 15 /var/lib/gas-audit/audit.db | grep -q "SQLite format"'
else
  bad "no ledger snapshot yet in /var/lib/gas-audit (it appears after the broker's first checkpoint)"
fi
code="$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/mcp")"
if [ "$VM" = 1 ]; then
  got="$(stat -c '%U %G %a' "$CHANNEL" 2>/dev/null)"
  [ "$got" = "gas gas-channel-socket 710" ] && ok "the gateway's channel ($CHANNEL) is gas's, open to group gas-channel-socket only" \
    || bad "the gateway's channel $CHANNEL is ${got:-missing}"
  [ "$code" = 000 ] && ok "the gateway binds no TCP port: nothing answers on 127.0.0.1:$PORT" \
    || bad "something answers on 127.0.0.1:$PORT ($code), where the gateway binds nothing in vm mode"
else
  [ "$code" = 401 ] && ok "the gateway answers on 127.0.0.1:$PORT and wants its token" || bad "the gateway on 127.0.0.1:$PORT answered ${code:-nothing}"
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
