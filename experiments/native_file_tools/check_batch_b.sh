#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# Phase 0, batch B, on the host: the checks that need no session VM and no
# real model. Per Claude Code version, with the interactive launch's flags:
#   check 1   do Grep and Glob start a process?               probes.py tools
#   check 2   does a native Edit run during an MCP call?      probes.py parallel
#   check 4   a change made outside Claude Code, then a rewind; what the next
#             request tells the model                         rewind_probe.py --external
#   check 5   Edit and Write on awkward input, and the commit's check on them
#                                                             probes.py edits
#   check 8   how /compact carries an earlier edit            rewind_probe.py --compact
#   check 9   an answer held 150 s, with pings and without    probes.py hold
#   check 11  a project .mcp.json under --strict-mcp-config   probes.py mcpconfig
# Once:
#   check 7   a Landlock write rule through a bind mount      probes.py landlock
#   check 12  how coarse the change time is here              probes.py timestamps
#
# Usage: bash check_batch_b.sh OUT_DIR
# Env:   CLAUDE_VERSIONS ("2.1.121 2.1.317"), CC_CACHE ($HOME/.cache/gas-native-files)
set -uo pipefail

OUT="$(mkdir -p "${1:?usage: $0 OUT_DIR}" && cd "$1" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLAUDE_VERSIONS="${CLAUDE_VERSIONS:-2.1.121 2.1.317}"
CC_CACHE="${CC_CACHE:-$HOME/.cache/gas-native-files}"

claude_bin() {
  local v=$1 prefix="$CC_CACHE/claude-code-$1"
  if [ ! -x "$prefix/node_modules/.bin/claude" ]; then
    mkdir -p "$prefix"
    npm install --prefix "$prefix" --no-audit --no-fund --loglevel=error "@anthropic-ai/claude-code@$v" \
      >"$OUT/npm-$v.txt" 2>&1 || return 1
  fi
  echo "$prefix/node_modules/.bin/claude"
}

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# rewind_probe.py against its own scripted model, which dumps every request.
rewind() {
  local v=$1 bin=$2 mode=$3 dir="$OUT/$1/rewind-$3" port model
  mkdir -p "$dir"
  : >"$dir/model.jsonl"
  port="$(free_port)"
  node "$HERE/native_model.mjs" --port "$port" --log "$dir/model.jsonl" --dump-dir "$dir/requests" --dump-all \
    2>"$dir/model.err" &
  model=$!
  for _ in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done
  timeout 300 python3 "$HERE/rewind_probe.py" --claude "$bin" --variant launch --out "$dir" \
    --model-url "http://127.0.0.1:$port" --model-log "$dir/model.jsonl" --label "$v" "--$mode" 2>"$dir/probe.err"
  kill "$model" 2>/dev/null
  wait "$model" 2>/dev/null
}

declare -A BIN
holds=()
for v in $CLAUDE_VERSIONS; do
  if ! BIN[$v]="$(claude_bin "$v")"; then
    echo "  FAIL  Claude Code $v did not install: $(tail -n 2 "$OUT/npm-$v.txt" | tr '\n' ' ')"
    continue
  fi
  echo "  NOTE  Claude Code $v: $(timeout 30 "${BIN[$v]}" --version 2>/dev/null | head -n 1)"
  # The 150 s holds run beside everything else.
  mkdir -p "$OUT/$v"
  python3 "$HERE/probes.py" hold --claude "${BIN[$v]}" --label "$v" --out "$OUT/$v/hold" >"$OUT/$v/hold.txt" 2>&1 &
  holds+=($!)
done

for v in $CLAUDE_VERSIONS; do
  bin="${BIN[$v]:-}"
  [ -n "$bin" ] || continue
  for check in tools parallel edits mcpconfig; do
    timeout 900 python3 "$HERE/probes.py" "$check" --claude "$bin" --label "$v" --out "$OUT/$v/$check" \
      || echo "  FAIL  $v $check: exit $? (output under $OUT/$v/$check)"
  done
  rewind "$v" "$bin" external
  rewind "$v" "$bin" compact
done

python3 "$HERE/probes.py" timestamps --out "$OUT/timestamps"
python3 "$HERE/probes.py" landlock --out "$OUT/landlock"

for pid in "${holds[@]}"; do wait "$pid"; done
for v in $CLAUDE_VERSIONS; do
  [ -f "$OUT/$v/hold.txt" ] && cat "$OUT/$v/hold.txt"
done
