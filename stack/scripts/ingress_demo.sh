#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# Untrusted tool results judged by the real DefenseClaw with the AMD rule pack
# (scripts/ingress_demo.mjs): workspace results that carry a hidden
# instruction, a private key or tag-character smuggling are withheld from the
# model and narrow the turn; an outside Q&A answer taints the session even
# when it is clean. Starts DefenseClaw (platforms/halo/start_defenseclaw.sh)
# unless one is already running, and stops it after if it started it.
#
# Usage: bash scripts/ingress_demo.sh [workdir]
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
command -v node >/dev/null 2>&1 || { echo "[ingress] FATAL: node not on PATH" >&2; exit 2; }
DIR="${1:-$STACK/artifacts/ingress}"

dc="$(bash "$STACK/platforms/halo/start_defenseclaw.sh" 2>&1)"
DEFENSECLAW_URL="$(sed -n 's/^DEFENSECLAW_URL=//p' <<<"$dc")"
DEFENSECLAW_TOKEN_FILE="$(sed -n 's/^DEFENSECLAW_TOKEN_FILE=//p' <<<"$dc")"
[ -n "$DEFENSECLAW_URL" ] || { echo "[ingress] FATAL: DefenseClaw did not start:"; echo "$dc"; exit 2; } >&2
export DEFENSECLAW_URL DEFENSECLAW_TOKEN_FILE
grep -q "already running" <<<"$dc" \
  || trap 'bash "$STACK/platforms/halo/start_defenseclaw.sh" --stop >/dev/null' EXIT

node "$HERE/ingress_demo.mjs" "$DIR"
