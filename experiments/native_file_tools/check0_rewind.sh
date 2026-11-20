#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# Check 0a of the native file tools plan, on the host: for each Claude Code
# version and each set of launch flags, does a native Edit run, does the
# rewind menu open, and does "restore code" put the file back? One scripted
# model per run (native_model.mjs), one pseudo-terminal per run
# (rewind_probe.py). Nothing here needs a key, a model or the session VM.
#
# Usage: bash check0_rewind.sh OUT_DIR
# Env:   CLAUDE_VERSIONS  ("2.1.121 2.1.317")
#        CC_CACHE         ($HOME/.cache/gas-native-files): each version is
#                         installed under its own prefix there, never globally
#        VARIANTS         ("launch bare_tools hook_safe plain")
#        PORT_BASE        (18660)
#
# Prints PASS, FAIL and NOTE lines. Per version: PASS when at least one of the
# governed variants (launch, bare_tools, hook_safe) restores a native edit
# with rewind, FAIL when none does. "plain" is a control without the launch's
# flags, and never decides.
set -uo pipefail

OUT="$(mkdir -p "${1:?usage: $0 OUT_DIR}" && cd "$1" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLAUDE_VERSIONS="${CLAUDE_VERSIONS:-2.1.121 2.1.317}"
CC_CACHE="${CC_CACHE:-$HOME/.cache/gas-native-files}"
VARIANTS="${VARIANTS:-launch bare_tools hook_safe plain}"
PORT_BASE="${PORT_BASE:-18660}"

wait_port() {
  local port=$1
  for _ in $(seq 1 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

n=0
for v in $CLAUDE_VERSIONS; do
  prefix="$CC_CACHE/claude-code-$v"
  bin="$prefix/node_modules/.bin/claude"
  if [ ! -x "$bin" ]; then
    mkdir -p "$prefix"
    if ! npm install --prefix "$prefix" --no-audit --no-fund --loglevel=error "@anthropic-ai/claude-code@$v" \
      >"$OUT/npm-$v.txt" 2>&1; then
      echo "  FAIL  Claude Code $v did not install: $(tail -n 2 "$OUT/npm-$v.txt" | tr '\n' ' ')"
      continue
    fi
  fi
  got="$(timeout 30 "$bin" --version 2>/dev/null | head -n 1)"
  echo "  NOTE  Claude Code $v from $prefix reports: ${got:-no version}"
  governed_ok=""
  for variant in $VARIANTS; do
    port=$((PORT_BASE + n))
    n=$((n + 1))
    dir="$OUT/$v/$variant"
    mkdir -p "$dir"
    : >"$dir/model.jsonl"
    node "$HERE/native_model.mjs" --port "$port" --log "$dir/model.jsonl" --dump-dir "$dir/requests" \
      2>"$dir/model.err" &
    model=$!
    if ! wait_port "$port"; then
      echo "  FAIL  $v $variant: the scripted model did not listen on $port: $(tail -n 2 "$dir/model.err" | tr '\n' ' ')"
      kill "$model" 2>/dev/null
      continue
    fi
    timeout 300 python3 "$HERE/rewind_probe.py" --claude "$bin" --variant "$variant" --out "$dir" \
      --model-url "http://127.0.0.1:$port" --model-log "$dir/model.jsonl" --label "$v" 2>"$dir/probe.err"
    rc=$?
    [ "$rc" -eq 124 ] && echo "  FAIL  $v $variant: the probe ran past 300 s (screens in $dir/screens)"
    kill "$model" 2>/dev/null
    wait "$model" 2>/dev/null
    case "$variant" in launch | bare_tools | hook_safe)
      if python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("works") else 1)' \
        "$dir/result.json" 2>/dev/null; then
        governed_ok="$governed_ok $variant"
      fi
      ;;
    esac
  done
  if [ -n "$governed_ok" ]; then
    echo "  PASS  Claude Code $v: rewind restores a native edit under:$governed_ok"
  else
    echo "  FAIL  Claude Code $v: no governed launch variant restored a native edit with rewind (screens under $OUT/$v/*/screens)"
  fi
done
