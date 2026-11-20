#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# Phase 0, batch C, on the host. Batch B found that under --bare, --tools can
# only narrow Claude Code's tools: Write, Grep and Glob are never offered. The
# hook-safe flags (--setting-sources "" --strict-mcp-config, no --bare) offer
# them, so per Claude Code version:
#   hooksafe, under both flag sets: with the file tools offered, does a
#             planted project, local or user hook, a project MCP server or
#             CLAUDE.md get in?
#   check 1   Grep and Glob under the hook-safe flags: do they start a process?
#   check 5   the Edit and Write corpus under the hook-safe flags, and again
#             under the launch's own, with the check's trailing-space rule
#
# Usage: bash check_batch_c.sh OUT_DIR
# Env:   CLAUDE_VERSIONS ("2.1.121 2.1.317"), CC_CACHE ($HOME/.cache/gas-native-files)
set -uo pipefail

OUT="$(mkdir -p "${1:?usage: $0 OUT_DIR}" && cd "$1" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLAUDE_VERSIONS="${CLAUDE_VERSIONS:-2.1.121 2.1.317}"
CC_CACHE="${CC_CACHE:-$HOME/.cache/gas-native-files}"

for v in $CLAUDE_VERSIONS; do
  bin="$CC_CACHE/claude-code-$v/node_modules/.bin/claude"
  if [ ! -x "$bin" ]; then
    echo "  FAIL  no Claude Code $v at $bin: run check 0a first"
    continue
  fi
  echo "  NOTE  Claude Code $v: $(timeout 30 "$bin" --version 2>/dev/null | head -n 1)"
  for run in "hooksafe launch" "hooksafe hook_safe" "tools hook_safe" "edits hook_safe" "edits launch"; do
    set -- $run
    timeout 900 python3 "$HERE/probes.py" "$1" --flags "$2" --claude "$bin" --label "$v" --out "$OUT/$v/$1-$2" \
      || echo "  FAIL  $v $1 ($2): exit $? (output under $OUT/$v/$1-$2)"
  done
done
