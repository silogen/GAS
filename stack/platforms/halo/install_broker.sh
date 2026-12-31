#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_broker.sh — run the broker as its own principal (needs sudo).
#
#   sudo bash stack/platforms/halo/install_broker.sh <gateway-user> [<helper-user> [<proxy-user>]]
#
# Creates:
#   user  gas-broker (no login) runs brokerd, the only writer of the ledger
#   /var/lib/gas-broker/audit.db  the ledger, owned by gas-broker (dir 0700)
#   /run/gas-broker/gateway.sock  group = the gateway user's group,        mode 0660
#   /run/gas-broker/helper.sock   group = the sandbox helper user's group, mode 0660
#   /run/gas-broker/proxy.sock    group = the credential proxy's group,    mode 0660
#   systemd unit gas-broker.service
#
# The helper and the proxy default to the gateway user. Give each its own user
# for the checks to hold against a compromised gateway: a helper whose config,
# or a proxy whose App key, the gateway's uid can change does not stop it.
# The broker reads the envelope policies and pins from AXIS_POLICY_DIR (default
# the stack's platforms/halo) and the default policy from AXIS_POLICY: the
# same files the gateway uses, or its receipts' policies will not match. It
# mints turn and catalog leases from the catalog at AXIS_CATALOG (default the
# stack's), whose pin it checks at start: the gateway's should be the same.
#
# It trusts the catalog and those policies only as a signed authority manifest
# names them (shared/authority_manifest.js), and refuses to start without one:
#   AUTHORITY_ANCHORS   the trust anchors: the keys that may sign it. Installed
#                       root-owned as /etc/gas/trust/authority-anchors.json.
#   AUTHORITY_MANIFEST  the manifest, with its .sig beside it. Installed as
#                       /etc/gas/authority/authority.manifest.json(.sig).
# Build and sign one with scripts/sign_authority_manifest.mjs, and give the
# gateway the same GAS_AUTHORITY_MANIFEST and GAS_AUTHORITY_ANCHORS.
# It runs from this checkout, which the desk user can change (GAS_LAYOUT=user),
# so not as GAS_PROFILE=production; install_service_accounts.sh installs the
# protected layout, broker included. It opens no approver socket either, so
# it mints an approved turn on the approver the gateway names; the protected
# layout mints only on what the approver recorded with the broker.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
[ $# -ge 1 ] || { echo "usage: $0 <gateway-user> [<helper-user> [<proxy-user>]]" >&2; exit 64; }
GW_USER="$1"
HELPER_USER="${2:-$GW_USER}"
PROXY_USER="${3:-$GW_USER}"
STACK="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NODE="$(command -v node)"
POLICY_DIR="${AXIS_POLICY_DIR:-$STACK/platforms/halo}"
DEFAULT_POLICY="${AXIS_POLICY:-/etc/axis/coding-agent.yaml}"
CATALOG="${AXIS_CATALOG:-$STACK/catalog/deskside.catalog.json}"
ANCHORS_SRC="${AUTHORITY_ANCHORS:-}"
MANIFEST_SRC="${AUTHORITY_MANIFEST:-}"
ANCHORS=/etc/gas/trust/authority-anchors.json
MANIFEST=/etc/gas/authority/authority.manifest.json
[ -f "$ANCHORS_SRC" ] || { echo "set AUTHORITY_ANCHORS to the trust anchors file" >&2; exit 64; }
[ -f "$MANIFEST_SRC" ] && [ -f "$MANIFEST_SRC.sig" ] || { echo "set AUTHORITY_MANIFEST to a signed manifest, with its .sig beside it" >&2; exit 64; }

for u in "$GW_USER" "$HELPER_USER" "$PROXY_USER"; do
  id "$u" >/dev/null || { echo "no user $u" >&2; exit 2; }
done
gid_of() { getent group "$1" | cut -d: -f3; }
GW_GROUP="$(id -gn "$GW_USER")"
HELPER_GROUP="$(id -gn "$HELPER_USER")"
PROXY_GROUP="$(id -gn "$PROXY_USER")"

id gas-broker >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gas-broker
# Giving each socket its caller's group needs membership of that group.
for g in "$GW_GROUP" "$HELPER_GROUP" "$PROXY_GROUP"; do usermod -aG "$g" gas-broker; done
if id -nG "$GW_USER" | tr ' ' '\n' | grep -qx gas-broker; then
  echo "$GW_USER is in the gas-broker group; remove it (gpasswd -d $GW_USER gas-broker)" >&2; exit 2
fi

install -d -o gas-broker -g gas-broker -m 0700 /var/lib/gas-broker
install -d -o root -g root -m 0755 /etc/gas /etc/gas/trust /etc/gas/authority
install -o root -g root -m 0644 "$ANCHORS_SRC" "$ANCHORS"
install -o root -g root -m 0644 "$MANIFEST_SRC" "$MANIFEST"
install -o root -g root -m 0644 "$MANIFEST_SRC.sig" "$MANIFEST.sig"
cat > /etc/systemd/system/gas-broker.service <<EOF
[Unit]
Description=GAS broker (the ledger's only writer; run receipts, ticket and apply checks)
After=network.target

[Service]
User=gas-broker
Group=gas-broker
RuntimeDirectory=gas-broker
RuntimeDirectoryMode=0755
UMask=0077
Environment=BROKER_AUDIT_DB=/var/lib/gas-broker/audit.db
Environment=BROKER_GATEWAY_SOCKET=/run/gas-broker/gateway.sock
Environment=BROKER_HELPER_SOCKET=/run/gas-broker/helper.sock
Environment=BROKER_PROXY_SOCKET=/run/gas-broker/proxy.sock
Environment=BROKER_GATEWAY_GID=$(gid_of "$GW_GROUP")
Environment=BROKER_HELPER_GID=$(gid_of "$HELPER_GROUP")
Environment=BROKER_PROXY_GID=$(gid_of "$PROXY_GROUP")
Environment=BROKER_RECEIPT_TTL_S=${BROKER_RECEIPT_TTL_S:-900}
Environment=GATEWAY_UID=$(id -u "$GW_USER")
Environment=GAS_LAYOUT=user
Environment=AXIS_POLICY_DIR=$POLICY_DIR
Environment=AXIS_POLICY=$DEFAULT_POLICY
Environment=AXIS_CATALOG=$CATALOG
Environment=GAS_AUTHORITY_MANIFEST=$MANIFEST
Environment=GAS_AUTHORITY_ANCHORS=$ANCHORS
ExecStart=$NODE $STACK/broker/brokerd.mjs
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/gas-broker

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now gas-broker.service
sleep 1
ls -l /run/gas-broker/
BROKER_UID="$(id -u gas-broker)"
echo "gateway:          GAS_BROKER_SOCKET=/run/gas-broker/gateway.sock  (AXIS_STATE_ROOT stays the gateway's own)"
echo "                  GAS_AUTHORITY_MANIFEST=$MANIFEST GAS_AUTHORITY_ANCHORS=$ANCHORS"
echo "sandbox helper:   \"broker\": {\"socket\": \"/run/gas-broker/helper.sock\", \"uid\": $BROKER_UID}"
echo "proxy, appliers:  GAS_BROKER_PROXY_SOCKET=/run/gas-broker/proxy.sock GAS_BROKER_UID=$BROKER_UID"
echo "                  (the credential proxy and the file, SQL and mail appliers; each one's user in group $PROXY_GROUP."
echo "                  This layout only: under install_service_accounts.sh that socket is the credential proxy's alone, and"
echo "                  the broker refuses to start with another account in its group)"
echo "scripts:          spawn_subagent_session.sh, mint_child_lease.mjs, revoke_lease.mjs, work_conversation.mjs and"
echo "                  the session_start emitters go through the broker when they get the gateway's GAS_BROKER_SOCKET"
echo "sampler service:  GAS_BROKER_SOCKET=/run/gas-broker/gateway.sock in the gateway user's"
echo "                  ~/.config/gas/device-sampler.env, then as that user: systemctl --user restart gas-device-sampler"
echo "readers:          ship_ledger.mjs, ship_otlp.mjs, audit_read.mjs and device_samples_report.mjs open the ledger file; as gas-broker:"
echo "  sudo -u gas-broker env AUDIT_DB=/var/lib/gas-broker/audit.db <SPLUNK_* env> $NODE $STACK/splunk/ship_ledger.mjs"
echo "existing ledger:  stop the gateway and gas-broker, then"
echo "  sqlite3 <its AUDIT_DB> \".backup '/var/lib/gas-broker/audit.db'\" && chown gas-broker: /var/lib/gas-broker/audit.db"
echo "  mv <its AUDIT_DB> <its AUDIT_DB>.pre-broker   (a script run without GAS_BROKER_SOCKET then finds no lease there)"
echo "  if it was shipped to Splunk: mv <its AUDIT_DB>.splunk-shipped /var/lib/gas-broker/audit.db.splunk-shipped,"
echo "  and <its AUDIT_DB>.splunk-shipped-authority-log to /var/lib/gas-broker/audit.db.splunk-shipped-authority-log,"
echo "  and <its AUDIT_DB>.splunk-ao-shipped (ship_otlp.mjs) to /var/lib/gas-broker/audit.db.splunk-ao-shipped,"
echo "  chown gas-broker: on them"
echo "  systemctl start gas-broker"
