#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# door-watch.sh GAS_STACK_DIR DOOR_SOCKET LOG
# Timestamped `session_door.mjs watch`: the hold, the waiting calls and who approved, as the developer sees them.
set -u
STACK=${1:?stack dir}; DOOR=${2:?door socket}; LOG=${3:?log file}
node "$STACK/scripts/session_door.mjs" watch --door "$DOOR" --interval 1 2>&1 |
  while IFS= read -r line; do echo "$(date -u +%T) $line"; done >> "$LOG"
