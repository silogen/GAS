#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_approver.sh — run the approver as its own principal (needs sudo).
#
#   sudo bash stack/platforms/halo/install_approver.sh <gateway-user> <approver-user>...
#
# Creates:
#   user  gas-approver   (no login) runs approverd
#   group gas-approvers  the humans who may approve; the gateway user must not be in it
#   /run/gas-approver/gateway.sock  group = the gateway user's group, mode 0660
#   /run/gas-approver/admin.sock    group = gas-approvers,           mode 0660
#   /run/gas-approver/requester.sock  group = $REQUESTER_GROUP,      mode 0660, only with
#                    REQUESTER_GROUP set (the session door's group): the developer answers
#                    their session's questions and decides its plans with gas-ask.
#                    APPROVER_SELF_APPROVE (off, ExecuteLocal, WriteCapable or catalog;
#                    default off) is the most they may approve for their own session's
#                    plan; catalog lets a row that says approver: self decide, up to its
#                    envelope, and gas claude then asks it in its own terminal.
#   /var/log/gas-approver/decisions.jsonl  owned by gas-approver
#   /usr/local/libexec/gas-approver/peercred  root-owned, unless GAS_PEERCRED_BIN names one
#   systemd unit gas-approver.service
#
# Then start the gateway with APPROVER_GATEWAY_SOCKET=/run/gas-approver/gateway.sock.
# Approvers run: APPROVER_ADMIN_SOCKET=/run/gas-approver/admin.sock node stack/approver/gas-approve.mjs list
# The kernel names each approver on the admin socket (SO_PEERCRED, through
# the peercred helper), and nobody approves a request from their own session.
#
# STACK and NODE default to this checkout and the node on PATH;
# install_service_accounts.sh sets them to the root-owned copies in /opt/gas,
# GAS_PEERCRED_BIN to its gas-peercred, and APPROVER_BROKER_SOCKET and
# GAS_BROKER_UID to the broker's approver socket: there the approver records
# each turn it approves, and the broker mints the approved lease against that
# record. gas-approver must then be in that socket's group.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
[ $# -ge 2 ] || { echo "usage: $0 <gateway-user> <approver-user>..." >&2; exit 64; }
GW_USER="$1"; shift
STACK="${STACK:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
NODE="${NODE:-$(command -v node)}"
[ -x "$NODE" ] || { echo "no node; set NODE" >&2; exit 2; }

id "$GW_USER" >/dev/null || { echo "no user $GW_USER" >&2; exit 2; }
for u in "$@"; do
  [ "$u" != "$GW_USER" ] || { echo "the gateway user cannot be an approver" >&2; exit 2; }
  id "$u" >/dev/null || { echo "no user $u" >&2; exit 2; }
done

GW_GROUP="$(id -gn "$GW_USER")"
getent group gas-approvers >/dev/null || groupadd --system gas-approvers
id gas-approver >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gas-approver
usermod -aG "$GW_GROUP" gas-approver
usermod -aG gas-approvers gas-approver
for u in "$@"; do usermod -aG gas-approvers "$u"; done
if id -nG "$GW_USER" | tr ' ' '\n' | grep -qx gas-approvers; then
  echo "$GW_USER is in gas-approvers; remove it (gpasswd -d $GW_USER gas-approvers)" >&2; exit 2
fi
SELF_APPROVE="${APPROVER_SELF_APPROVE:-off}"
case "$SELF_APPROVE" in off|ExecuteLocal|WriteCapable|catalog) ;; *) echo "APPROVER_SELF_APPROVE is off, ExecuteLocal, WriteCapable or catalog" >&2; exit 2 ;; esac
REQUESTER_ENV=""
if [ -n "${REQUESTER_GROUP:-}" ]; then
  getent group "$REQUESTER_GROUP" >/dev/null || { echo "no group $REQUESTER_GROUP" >&2; exit 2; }
  # The approver sets the socket's group, so it must be in it.
  usermod -aG "$REQUESTER_GROUP" gas-approver
  REQUESTER_ENV="Environment=APPROVER_REQUESTER_SOCKET=/run/gas-approver/requester.sock
Environment=APPROVER_REQUESTER_GID=$(getent group "$REQUESTER_GROUP" | cut -d: -f3)
Environment=APPROVER_SELF_APPROVE=$SELF_APPROVE"
fi

install -d -o gas-approver -g gas-approver -m 0750 /var/log/gas-approver
PEERCRED="${GAS_PEERCRED_BIN:-}"
if [ -z "$PEERCRED" ]; then
  command -v cc >/dev/null || { echo "no C compiler (cc): it builds the helper that reads who asks on the admin socket" >&2; exit 2; }
  install -d -o root -g root -m 0755 /usr/local/libexec/gas-approver
  # The file applier's hardening (shared/peercred.js compilePeercred).
  cc -O2 -std=c11 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie \
    -Wl,-z,relro,-z,now -o /usr/local/libexec/gas-approver/peercred "$STACK/shared/peercred.c"
  chown root:root /usr/local/libexec/gas-approver/peercred
  chmod 0755 /usr/local/libexec/gas-approver/peercred
  PEERCRED=/usr/local/libexec/gas-approver/peercred
fi
[ -x "$PEERCRED" ] || { echo "GAS_PEERCRED_BIN $PEERCRED is not executable" >&2; exit 2; }
BROKER_SOCK="${APPROVER_BROKER_SOCKET:-}"
BROKER_ENV=""
if [ -n "$BROKER_SOCK" ]; then
  [ -n "${GAS_BROKER_UID:-}" ] || { echo "APPROVER_BROKER_SOCKET needs GAS_BROKER_UID" >&2; exit 2; }
  BROKER_ENV="Environment=APPROVER_BROKER_SOCKET=$BROKER_SOCK
Environment=GAS_BROKER_UID=$GAS_BROKER_UID
Environment=GAS_PROFILE=production"
fi
cat > /etc/systemd/system/gas-approver.service <<EOF
[Unit]
Description=GAS approver (held turns and commands, stop)
After=network.target$([ -z "$BROKER_SOCK" ] || echo " gas-broker.service")

[Service]
User=gas-approver
Group=gas-approver
RuntimeDirectory=gas-approver
RuntimeDirectoryMode=0755
Environment=APPROVER_GATEWAY_SOCKET=/run/gas-approver/gateway.sock
Environment=APPROVER_ADMIN_SOCKET=/run/gas-approver/admin.sock
Environment=APPROVER_GATEWAY_GID=$(getent group "$GW_GROUP" | cut -d: -f3)
Environment=APPROVER_ADMIN_GID=$(getent group gas-approvers | cut -d: -f3)
Environment=APPROVER_LOG=/var/log/gas-approver/decisions.jsonl
Environment=APPROVER_TIMEOUT_S=${APPROVER_TIMEOUT_S:-600}
Environment=GATEWAY_UID=$(id -u "$GW_USER")
Environment=GAS_PEERCRED_BIN=$PEERCRED
$REQUESTER_ENV
$BROKER_ENV
ExecStart=$NODE $STACK/approver/approverd.mjs
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/log/gas-approver

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now gas-approver.service
sleep 1
ls -l /run/gas-approver/
echo "gateway: APPROVER_GATEWAY_SOCKET=/run/gas-approver/gateway.sock"
echo "approvers (log in again for the group): APPROVER_ADMIN_SOCKET=/run/gas-approver/admin.sock node $STACK/approver/gas-approve.mjs list"
[ -z "$REQUESTER_ENV" ] || echo "developers ($REQUESTER_GROUP; self-approve $SELF_APPROVE): gas ask watch (or ${NODE:-node} $STACK/approver/gas-ask.mjs watch)"
