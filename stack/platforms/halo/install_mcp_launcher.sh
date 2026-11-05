#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_mcp_launcher.sh — run outside MCP servers contained (needs sudo).
#
#   sudo NODE="$(command -v node)" AXIS="$(command -v axis)" \
#     bash stack/platforms/halo/install_mcp_launcher.sh <gateway-user> <servers.json> [--protect <path>]...
#   sudo bash stack/platforms/halo/install_mcp_launcher.sh --uninstall
#
# <servers.json> is the GAS_MCP_SERVERS list the gateway reads. For each stdio
# entry that does not say "contain": false it creates:
#   user  gas-mcp-<name> (no login), the server's own account
#   /var/lib/gas-mcp/<name>                     its state folder, its account's, 0700
#   /etc/gas-mcp/policies/<name>.yaml, .digest  its AXIS policy, from axis-policy-outside-mcp.yaml
# and once:
#   /opt/gas-mcp                  root, read-only: the launcher, and copies of Node and AXIS
#   /etc/gas-mcp/launcher.json    root, 0600: the servers it may start, and how
#   /etc/gas-mcp/launcher.token   root:<the gateway user's group>, 0640
#   /run/gas-mcp/launcher.sock    root:<the gateway user's group>, 0660
#   systemd unit gas-mcp-launcher.service (root, Delegate=yes)
#
# Each server's command and `read` paths must already be installed where only
# root can change them, outside every home; an entry with `hosts` needs ip and
# iptables, for AXIS's proxy. An entry that cannot be contained is refused and
# nothing changes. --protect adds paths no server may see, such as the
# gateway's AUDIT_DB folder (the gateway checks its own again at start). Re-run
# after editing the list: the gateway must read the same list, or the launcher
# refuses its servers (entry_mismatch).
#
# Then start the gateway with
#   GAS_MCP_SERVERS=<servers.json>
#   GAS_MCP_LAUNCHER_SOCKET=/run/gas-mcp/launcher.sock
#   GAS_MCP_LAUNCHER_TOKEN_FILE=/etc/gas-mcp/launcher.token
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
STACK="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OPT=/opt/gas-mcp ETC=/etc/gas-mcp VAR=/var/lib/gas-mcp
UNIT=/etc/systemd/system/gas-mcp-launcher.service
die(){ echo "install_mcp_launcher: $*" >&2; exit 2; }

if [ "${1:-}" = --uninstall ]; then
  systemctl disable --now gas-mcp-launcher.service 2>/dev/null || true
  rm -f "$UNIT"
  systemctl daemon-reload
  rm -rf "$OPT"
  echo "removed gas-mcp-launcher.service and $OPT"
  echo "kept: $ETC (the token and policies), $VAR (each server's state) and the gas-mcp-* accounts"
  exit 0
fi

[ $# -ge 2 ] || { echo "usage: $0 <gateway-user> <servers.json> [--protect <path>]... | --uninstall" >&2; exit 64; }
GW_USER="$1"; SERVERS="$(realpath "$2")"; shift 2
PROTECT=()
while [ $# -gt 0 ]; do
  case "$1" in
    --protect) PROTECT+=(--protect "$(realpath -m "$2")"); shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done

command -v systemctl >/dev/null || die "systemd is required"
id "$GW_USER" >/dev/null 2>&1 || die "no user $GW_USER"
case "$GW_USER" in root|gas-mcp-*) die "<gateway-user> is the account the gateway runs as" ;; esac
GW_GROUP="$(id -gn "$GW_USER")"
GW_GID="$(id -g "$GW_USER")"
GW_HOME="$(getent passwd "$GW_USER" | cut -d: -f6)"
[ -s "$SERVERS" ] || die "no server list at $SERVERS"
NODE="${NODE:-}"
[ -n "$NODE" ] && [ -x "$NODE" ] || die 'set NODE to Node 22: sudo NODE="$(command -v node)" ...'
[ "$("$NODE" -p 'Number(process.versions.node.split(".")[0])')" -ge 22 ] || die "NODE must be Node 22 or newer"
AXIS="${AXIS:-}"
[ -n "$AXIS" ] && [ -x "$AXIS" ] || die 'set AXIS to the axis binary: sudo AXIS="$(command -v axis)" ...'
[ -d "$STACK/node_modules/yaml" ] || die "run npm ci in $STACK first"
for t in unshare mkfifo; do command -v "$t" >/dev/null || die "$t is missing (util-linux, coreutils)"; done
CFG=("$NODE" "$STACK/mcp_launcher/install_config.mjs")

echo "[gas-mcp] checking $SERVERS"
"${CFG[@]}" check "$SERVERS" --home "$GW_HOME" ${PROTECT[@]+"${PROTECT[@]}"} || die "nothing installed"
mapfile -t NAMES < <("${CFG[@]}" names "$SERVERS")
[ "${#NAMES[@]}" -gt 0 ] || die "no contained stdio server in $SERVERS"
if "$NODE" -e 'const l = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); process.exit(l.some((s) => s && s.command && s.contain !== false && (s.hosts ?? []).length) ? 0 : 1)' "$SERVERS"; then
  for t in ip iptables sysctl; do command -v "$t" >/dev/null || die "an entry names hosts, and AXIS's proxy needs $t"; done
fi

echo "[gas-mcp] accounts and state folders: ${NAMES[*]}"
install -d -o root -g root -m 0755 "$VAR"
for n in "${NAMES[@]}"; do
  a="gas-mcp-$n"
  id "$a" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir "$VAR/$n" --shell /usr/sbin/nologin "$a"
  if id -nG "$GW_USER" | tr ' ' '\n' | grep -qx "$a"; then die "$GW_USER is in the $a group; remove it (gpasswd -d $GW_USER $a)"; fi
  install -d -o "$a" -g "$a" -m 0700 "$VAR/$n"
done

echo "[gas-mcp] $OPT: the launcher, Node and AXIS, root's"
install -d -o root -g root -m 0755 "$OPT" "$OPT/bin" "$OPT/stack" "$OPT/stack/mcp_launcher"
install -o root -g root -m 0755 "$NODE" "$OPT/bin/node"
install -o root -g root -m 0755 "$AXIS" "$OPT/bin/axis"
for f in axis-seccomp-launcher axis-netns-helper; do
  [ -x "$(dirname "$AXIS")/$f" ] && install -o root -g root -m 0755 "$(dirname "$AXIS")/$f" "$OPT/bin/$f"
done
for f in launcherd.mjs protocol.js; do install -o root -g root -m 0644 "$STACK/mcp_launcher/$f" "$OPT/stack/mcp_launcher/$f"; done

install -d -o root -g root -m 0755 "$ETC"
if [ ! -s "$ETC/launcher.token" ]; then
  (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$ETC/launcher.token")
fi
chown "root:$GW_GROUP" "$ETC/launcher.token"; chmod 0640 "$ETC/launcher.token"

echo "[gas-mcp] policies and $ETC/launcher.json"
"${CFG[@]}" write "$SERVERS" --out "$ETC" --socket-gid "$GW_GID" --axis "$OPT/bin/axis" \
  --unshare "$(command -v unshare)" --mkfifo "$(command -v mkfifo)" --home "$GW_HOME" ${PROTECT[@]+"${PROTECT[@]}"} \
  || die "nothing started"

cat > "$UNIT" <<EOF
[Unit]
Description=GAS outside MCP launcher (each stdio server as its own account, under AXIS)
After=network.target

[Service]
User=root
Environment=MCP_LAUNCHER_CONFIG=$ETC/launcher.json
ExecStart=$OPT/bin/node $OPT/stack/mcp_launcher/launcherd.mjs
RuntimeDirectory=gas-mcp
RuntimeDirectoryMode=0755
# Its own cgroup to give each server one with its limits, and to kill.
Delegate=yes
KillMode=control-group
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
# Switch to a server's account, own its files, and set up AXIS's namespaces.
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SYS_ADMIN CAP_NET_ADMIN CAP_NET_RAW CAP_KILL
# What every server it starts cannot see, beneath its own policy. The pinned
# AXIS does not stop connect() to a unix socket, so the sockets any account
# may use (the system bus, the journal, container and snap daemons) go too.
ProtectHome=yes
PrivateTmp=yes
ProtectSystem=full
InaccessiblePaths=-/etc/gas -/var/lib/gas -/var/lib/gas-broker -/var/lib/gas-sandbox -/var/lib/gas-audit -/var/lib/gas-policy -/run/gas-broker -/run/gas-approver -/run/gas-sandbox -/run/gas-cred
InaccessiblePaths=-/run/dbus -/var/run/dbus -/run/systemd/journal -/run/docker.sock -/var/run/docker.sock -/run/containerd -/run/podman -/run/snapd.socket -/run/snapd-snap.socket
UMask=0077
LimitCORE=0

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable gas-mcp-launcher.service >/dev/null
systemctl restart gas-mcp-launcher.service
for _ in $(seq 1 50); do
  [ -S /run/gas-mcp/launcher.sock ] && break
  systemctl is-active --quiet gas-mcp-launcher.service || break
  sleep 0.2
done
[ -S /run/gas-mcp/launcher.sock ] || { systemctl --no-pager --lines=20 status gas-mcp-launcher.service || true; die "the launcher did not start"; }
ls -l /run/gas-mcp/launcher.sock "$ETC/launcher.token"
cat <<EOF

The launcher runs (journalctl -u gas-mcp-launcher -f). Start the gateway, as $GW_USER, with
  GAS_MCP_SERVERS=$SERVERS
  GAS_MCP_LAUNCHER_SOCKET=/run/gas-mcp/launcher.sock
  GAS_MCP_LAUNCHER_TOKEN_FILE=$ETC/launcher.token
EOF
