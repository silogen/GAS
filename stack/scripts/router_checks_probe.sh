#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# The semantic router's jailbreak check for the experimental
# GAS_ROUTER_CHECKS=on, probed on this box (scripts/router_checks_probe.mjs),
# next to what DefenseClaw's rules say. Starts DefenseClaw
# (platforms/halo/start_defenseclaw.sh) unless one is already running. The
# router must already run with prompt_guard on:
#   ROUTER_CONFIG=platforms/halo/router-config-checks.yaml bash platforms/halo/start_router.sh
#
# Usage: [SEMANTIC_ROUTER_URL=http://127.0.0.1:18088] bash scripts/router_checks_probe.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
command -v node >/dev/null 2>&1 || { echo "[router] FATAL: node not on PATH" >&2; exit 2; }
export SEMANTIC_ROUTER_URL="${SEMANTIC_ROUTER_URL:-http://127.0.0.1:${ROUTER_API_PORT:-18088}}"

dc="$(bash "$STACK/platforms/halo/start_defenseclaw.sh" 2>&1)"
DEFENSECLAW_URL="$(sed -n 's/^DEFENSECLAW_URL=//p' <<<"$dc")"
DEFENSECLAW_TOKEN_FILE="$(sed -n 's/^DEFENSECLAW_TOKEN_FILE=//p' <<<"$dc")"
if [ -n "$DEFENSECLAW_URL" ]; then
  export DEFENSECLAW_URL DEFENSECLAW_TOKEN_FILE
  grep -q "already running" <<<"$dc" \
    || trap 'bash "$STACK/platforms/halo/start_defenseclaw.sh" --stop >/dev/null' EXIT
else
  echo "[router] DefenseClaw did not start; probing the router alone" >&2
fi

node "$HERE/router_checks_probe.mjs"
