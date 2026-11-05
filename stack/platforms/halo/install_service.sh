#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_service.sh — run the node device sampler as a systemd user service,
# so device_samples and runtime health are recorded while no agent session
# runs. No sudo. Writes into the same ledger as the gateway: AUDIT_DB (env.sh),
# or the broker's with GAS_BROKER_SOCKET in the overrides below.
#
#   bash stack/platforms/halo/install_service.sh            install, enable, start
#   bash stack/platforms/halo/install_service.sh --remove   stop, disable, remove the unit
#   bash stack/platforms/halo/install_service.sh --check    exit 0 when the service is active
#
# Overrides (DEVICE_SAMPLE_INTERVAL_MS, LEMON_ROUTER, AUDIT_DB, ...) go in
# ~/.config/gas/device-sampler.env, one VAR=value per line.
set -euo pipefail

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAME=gas-device-sampler.service
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT="$UNIT_DIR/$NAME"
say(){ printf '\n\033[1;32m[service]\033[0m %s\n' "$*"; }

if ! command -v systemctl >/dev/null || ! systemctl --user show-environment >/dev/null 2>&1; then
  echo "needs a systemd user manager (systemctl --user); start gateway/device_daemon.js another way" >&2
  exit 3
fi

case "${1:-}" in
  --check)
    systemctl --user is-active --quiet "$NAME"
    exit $? ;;
  --remove)
    systemctl --user disable --now "$NAME" 2>/dev/null || true
    rm -f "$UNIT"
    systemctl --user daemon-reload
    say "removed $NAME"
    exit 0 ;;
  "") ;;
  *) echo "unknown option: $1" >&2; exit 2 ;;
esac

mkdir -p "$UNIT_DIR"
cat > "$UNIT" <<EOF
[Unit]
Description=GAS node device sampler (device_samples, runtime health)

[Service]
Type=simple
EnvironmentFile=-%h/.config/gas/device-sampler.env
ExecStart=/bin/bash "$HALO_DIR/run_device_daemon.sh"
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now "$NAME" >/dev/null
systemctl --user restart "$NAME"
sleep 3
if ! systemctl --user is-active --quiet "$NAME"; then
  journalctl --user -u "$NAME" -n 20 --no-pager >&2 || true
  echo "FATAL: $NAME did not stay up" >&2
  exit 1
fi
say "$NAME active ($UNIT)"
if [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" != "yes" ]; then
  echo "  It runs while you are logged in. To keep it running after logout or across reboots:"
  echo "    sudo loginctl enable-linger $USER"
fi
