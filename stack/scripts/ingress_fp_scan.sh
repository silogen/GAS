#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# How often the ingress screen withholds or taints ordinary files, judged by the
# real DefenseClaw with the AMD rule pack (scripts/ingress_fp_scan.mjs). Starts
# DefenseClaw (platforms/halo/start_defenseclaw.sh) unless one is already
# running, and stops it after if it started it.
#
# Usage: bash scripts/ingress_fp_scan.sh [--name REGEX] [--max N] PATH...
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
command -v node >/dev/null 2>&1 || { echo "[fp] FATAL: node not on PATH" >&2; exit 2; }

dc="$(bash "$STACK/platforms/halo/start_defenseclaw.sh" 2>&1)"
DEFENSECLAW_URL="$(sed -n 's/^DEFENSECLAW_URL=//p' <<<"$dc")"
DEFENSECLAW_TOKEN_FILE="$(sed -n 's/^DEFENSECLAW_TOKEN_FILE=//p' <<<"$dc")"
[ -n "$DEFENSECLAW_URL" ] || { echo "[fp] FATAL: DefenseClaw did not start:"; echo "$dc"; exit 2; } >&2
export DEFENSECLAW_URL DEFENSECLAW_TOKEN_FILE
grep -q "already running" <<<"$dc" \
  || trap 'bash "$STACK/platforms/halo/start_defenseclaw.sh" --stop >/dev/null' EXIT

node "$HERE/ingress_fp_scan.mjs" "$@"
