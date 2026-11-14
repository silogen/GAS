#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# Phase 0, batch E, with the real model (real_model_probe.mjs), per Claude
# Code version, under the hook-safe flags with Read, Edit and Write offered:
#   check 8   a native write denied through native_denied and restored in
#             Claude Code's form in every later request: does the upstream
#             accept it, with thinking on and off, and does the prompt cache's
#             read keep growing?
#   check 10  an Edit's result rewritten to "a command changed the file since
#             you read it": what does the model do next?
# A baseline run with no rewrite gives the cache numbers to compare with.
#
# Usage: bash check_batch_e.sh OUT_DIR
# Env:   GW_ENV (/home/test/gw_env.sh: ANTHROPIC_BASE_URL and
#        ANTHROPIC_CUSTOM_HEADERS="Name: key"), CLAUDE_MODEL (claude-sonnet-4.6),
#        CLAUDE_VERSIONS ("2.1.121 2.1.317"), CC_CACHE ($HOME/.cache/gas-native-files)
set -uo pipefail

OUT="$(mkdir -p "${1:?usage: $0 OUT_DIR}" && cd "$1" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
GW_ENV="${GW_ENV:-/home/test/gw_env.sh}"
CLAUDE_VERSIONS="${CLAUDE_VERSIONS:-2.1.121 2.1.317}"
CC_CACHE="${CC_CACHE:-$HOME/.cache/gas-native-files}"

[ -r "$GW_ENV" ] || { echo "  FAIL  no frontier settings at GW_ENV=$GW_ENV"; exit 1; }
set +u
# shellcheck source=/dev/null
source "$GW_ENV"
set -u
[ -n "${ANTHROPIC_BASE_URL:-}" ] && [ -n "${ANTHROPIC_CUSTOM_HEADERS:-}" ] \
  || { echo "  FAIL  $GW_ENV sets no ANTHROPIC_BASE_URL or ANTHROPIC_CUSTOM_HEADERS"; exit 1; }
export UPSTREAM="$ANTHROPIC_BASE_URL"
export AUTH_HEADER="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
export AUTH_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
export MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
unset ANTHROPIC_BASE_URL ANTHROPIC_CUSTOM_HEADERS ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN
echo "  NOTE  model $MODEL through $(sed -E 's#(https?://[^/]+).*#\1#' <<<"$UPSTREAM")"

for v in $CLAUDE_VERSIONS; do
  bin="$CC_CACHE/claude-code-$v/node_modules/.bin/claude"
  if [ ! -x "$bin" ]; then
    echo "  FAIL  no Claude Code $v at $bin: run check 0a first"
    continue
  fi
  timeout 1500 node "$HERE/real_model_probe.mjs" --claude "$bin" --out "$OUT/$v" --label "$v" \
    || echo "  FAIL  $v: real_model_probe.mjs exit $? (output under $OUT/$v)"
done
