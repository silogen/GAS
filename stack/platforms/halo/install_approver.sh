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
#   /var/log/gas-approver/decisions.jsonl  owned by gas-approver
#   systemd unit gas-approver.service
#
# Then start the gateway with APPROVER_GATEWAY_SOCKET=/run/gas-approver/gateway.sock.
# Approvers run: APPROVER_ADMIN_SOCKET=/run/gas-approver/admin.sock node stack/approver/gas-approve.mjs list
#
# STACK and NODE default to this checkout and the node on PATH;
# install_service_accounts.sh sets them to the root-owned copies in /opt/gas.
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

install -d -o gas-approver -g gas-approver -m 0750 /var/log/gas-approver
cat > /etc/systemd/system/gas-approver.service <<EOF
[Unit]
Description=GAS approver (held turns and commands, stop)
After=network.target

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
