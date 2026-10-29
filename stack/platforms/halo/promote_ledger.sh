#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# promote_ledger.sh — move a ledger into the installed services, to the broker
# (shared/ledger_promote.js, freeze §8.6). Needs sudo, after
# install_service_accounts.sh, which calls this for --promote and for a ledger
# an earlier install gave the gateway.
#
#   sudo bash stack/platforms/halo/promote_ledger.sh <old AUDIT_DB>
#
# Stop its writer first (Ctrl-C a single-user gateway; the installer stops the
# services): its stop checkpoint is what shows it quiesced. The ledger is
# copied to /var/lib/gas-broker for gas-broker, and its wallet, state tree and
# fallback log to /var/lib/gas for gas (one already there stays). The copy is
# checked against the witness, and the old path gets a tombstone so nothing
# reopens it. The old ledger is kept beside it as <name>.moved-<time>. On any
# refusal nothing changes.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
[ $# -eq 1 ] || { echo "usage: $0 <old AUDIT_DB>" >&2; exit 64; }
OPT=/opt/gas ETC=/etc/gas VAR=/var/lib/gas BROKER=/var/lib/gas-broker
[ -x "$OPT/bin/node" ] && id gas >/dev/null 2>&1 && id gas-broker >/dev/null 2>&1 \
  || { echo "install the services first (install_service_accounts.sh)" >&2; exit 2; }
for unit in gas-gateway gas-broker; do
  if systemctl is-active --quiet "$unit.service"; then
    echo "$unit.service is running; stop it first (systemctl stop $unit)" >&2; exit 2
  fi
done
witness="$(sed -n 's/^LEDGER_WITNESS_URL=//p' "$ETC/broker.env" "$ETC/gateway.env" 2>/dev/null | head -1)"
args=(--source "$1" --target "$BROKER/audit.db" --owner "$(id -u gas-broker):$(id -g gas-broker)"
      --side-target "$VAR/audit.db" --side-owner "$(id -u gas):$(id -g gas)")
[ -z "$witness" ] || args+=(--witness "$witness" --witness-pubkey "$ETC/witness-key.pub.pem")
"$OPT/bin/node" "$OPT/stack/scripts/promote_ledger.mjs" "${args[@]}"
echo "promoted to $BROKER/audit.db; start it with: systemctl start gas-broker gas-gateway"
