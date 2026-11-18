#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Sourced by install.sh: whether the protected services this desk has
# installed (install_service_accounts.sh) can start a session now.
#
#   installed_desk_unready [unit dir] [/opt/gas] [door socket]
#
# prints what keeps them from it, one line each, and nothing when every
# installed unit is active, /opt/gas has the door's node and script, and the
# session door answers this user's status request (read-only: it starts
# nothing, and says nothing of whether a start would bind work).

SERVICE_UNITS="gas-broker gas-sandbox gas-policy gas-cred gas-gateway gas-approver"

installed_desk_unready(){
  local unit_dir="${1:-/etc/systemd/system}" opt="${2:-/opt/gas}" door="${3:-/run/gas-session/door.sock}" u state said
  for u in $SERVICE_UNITS; do
    [ -f "$unit_dir/$u.service" ] || continue
    systemctl is-active --quiet "$u.service" 2>/dev/null && continue
    state="$(systemctl is-active "$u.service" 2>/dev/null || true)"
    echo "$u is ${state:-in an unknown state}"
  done
  if [ ! -x "$opt/bin/node" ] || [ ! -f "$opt/stack/scripts/session_door.mjs" ]; then
    echo "$opt is incomplete: no bin/node or stack/scripts/session_door.mjs"
  elif [ ! -S "$door" ]; then
    echo "no session door at $door that $(id -un) can reach"
  elif ! said="$("$opt/bin/node" "$opt/stack/scripts/session_door.mjs" status --door "$door" 2>&1)"; then
    echo "the session door at $door does not answer $(id -un): $(tail -1 <<<"$said")"
  fi
}
