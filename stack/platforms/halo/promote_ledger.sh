#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# promote_ledger.sh — move a single-user ledger into the installed services
# (shared/ledger_promote.js, freeze §8.6). Needs sudo, after
# install_service_accounts.sh (which calls this for --promote).
#
#   sudo bash stack/platforms/halo/promote_ledger.sh <old AUDIT_DB>
#
# Stop the old gateway with Ctrl-C first: its stop checkpoint is what shows it
# quiesced. The ledger, its wallet and state tree are copied to /var/lib/gas
# for gas, checked against the witness, and the old path gets a tombstone so no
# gateway reopens it. The old ledger is kept beside it as <name>.moved-<time>.
# On any refusal nothing changes.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
[ $# -eq 1 ] || { echo "usage: $0 <old AUDIT_DB>" >&2; exit 64; }
OPT=/opt/gas ETC=/etc/gas VAR=/var/lib/gas
[ -x "$OPT/bin/node" ] && id gas >/dev/null 2>&1 || { echo "install the services first (install_service_accounts.sh)" >&2; exit 2; }
if systemctl is-active --quiet gas-gateway.service; then
  echo "gas-gateway.service is running; stop it first (systemctl stop gas-gateway)" >&2; exit 2
fi
witness="$(sed -n 's/^LEDGER_WITNESS_URL=//p' "$ETC/gateway.env" 2>/dev/null | tail -1)"
args=(--source "$1" --target "$VAR/audit.db" --owner "$(id -u gas):$(id -g gas)")
[ -z "$witness" ] || args+=(--witness "$witness" --witness-pubkey "$ETC/witness-key.pub.pem")
"$OPT/bin/node" "$OPT/stack/scripts/promote_ledger.mjs" "${args[@]}"
echo "promoted to $VAR/audit.db; start it with: systemctl start gas-gateway"
