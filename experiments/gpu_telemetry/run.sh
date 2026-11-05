#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# GPU telemetry A/B on a Strix Halo deskside: local Lemonade vs frontier.
#
# The same N prompts are sent through the unified gateway twice, once per arm,
# each arm bracketed by idle windows so the device baseline is measured in the
# same run:
#
#   local    : gateway -> Lemonade on the iGPU (LEMON_TRANSLATE_LOCAL=1)
#   frontier : gateway -> Anthropic-compatible frontier (LEMON_FORCE_FRONTIER=1)
#
# Each arm gets its own AUDIT_DB, so its device_samples (continuous, 1 s) and its
# llm.request events (per call) are separate. Phase boundaries go to
# $OUT/phases.json; analyze.mjs turns all of it into summary.md + timeline.svg.
#
# Env:
#   GW_ENV        file exporting ANTHROPIC_BASE_URL + ANTHROPIC_CUSTOM_HEADERS
#                 ("<header>: <key>") for the frontier arm. Or export both
#                 directly instead. Neither -> local only.
#   N=5  IDLE_S=20  MAX_TOKENS=400  INTERVAL_MS=1000
#   LEMON_UPSTREAM=http://127.0.0.1:13305  LEMON_MODEL=<loaded Lemonade model>
#   FRONTIER_MODEL=claude-sonnet-4.6  OUT=./out-<utc>  PORT=13480
set -euo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/../../stack" && pwd)"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" && nvm use 22 >/dev/null 2>&1 || true

N="${N:-5}"
IDLE_S="${IDLE_S:-20}"
MAX_TOKENS="${MAX_TOKENS:-400}"
INTERVAL_MS="${INTERVAL_MS:-1000}"
PORT="${PORT:-13480}"
LEMON_UPSTREAM="${LEMON_UPSTREAM:-http://127.0.0.1:13305}"
LEMON_MODEL="${LEMON_MODEL:-Qwen3-8B-GGUF}"
FRONTIER_MODEL="${FRONTIER_MODEL:-claude-sonnet-4.6}"
OUT="${OUT:-$HERE/out-$(date -u +%Y%m%dT%H%M%SZ)}"
PROMPT="${PROMPT:-Write a Python function that merges overlapping intervals, with a docstring and three test cases.}"
mkdir -p "$OUT"

now() { date +%s.%N; }
PHASES="$OUT/phases.jsonl"
: >"$PHASES"
mark() { printf '{"arm":"%s","phase":"%s","t0":%s,"t1":%s}\n' "$1" "$2" "$3" "$4" >>"$PHASES"; }

GW_PID=""
stop_gw() { [ -n "$GW_PID" ] && kill -TERM "$GW_PID" 2>/dev/null && wait "$GW_PID" 2>/dev/null; GW_PID=""; }
trap stop_gw EXIT

wait_port() { # TCP only: any HTTP request would be proxied upstream and logged
  for _ in $(seq 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && return 0
    sleep 0.1
  done
  echo "gateway did not come up on $PORT" >&2; return 1
}

call() { # $1=arm $2=i -> one Anthropic /v1/messages call through the gateway
  local body
  body=$(printf '{"model":"%s","max_tokens":%s,"messages":[{"role":"user","content":"%s (variant %s)"}]}' \
    "$LEMON_MODEL" "$MAX_TOKENS" "$PROMPT" "$2")
  curl -s -m 300 "http://127.0.0.1:$PORT/v1/messages" \
    -H 'content-type: application/json' -H 'anthropic-version: 2023-06-01' \
    -d "$body" -o "$OUT/$1-resp-$2.json" -w "  $1 call $2: http=%{http_code} %{time_total}s\n"
}

run_arm() { # $1=arm, gateway env via the caller
  local arm=$1 t0 t1
  echo "== arm $arm: idle ${IDLE_S}s / $N calls / idle ${IDLE_S}s =="
  t0=$(now); sleep "$IDLE_S"; t1=$(now); mark "$arm" idle_pre "$t0" "$t1"
  t0=$(now); for i in $(seq "$N"); do call "$arm" "$i"; done; t1=$(now); mark "$arm" load "$t0" "$t1"
  t0=$(now); sleep "$IDLE_S"; t1=$(now); mark "$arm" idle_post "$t0" "$t1"
  stop_gw
}

common_env() {
  export DEVICE_SAMPLE_INTERVAL_MS="$INTERVAL_MS" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$PORT"
  export AXIS_USER="${AXIS_USER:-gpu-exp}" AXIS_TENANT="${AXIS_TENANT:-gpu-exp}"
}

# --- arm 1: local Lemonade on the iGPU ---------------------------------------
(
  common_env
  AUDIT_DB="$OUT/local.db" AXIS_SESSION=gpu-exp-local \
  HARNESS_IN_VM=0 GATEWAY_CHANNEL=0 \
  LEMON_UPSTREAM="$LEMON_UPSTREAM" LEMON_MODEL="$LEMON_MODEL" LEMON_TRANSLATE_LOCAL=1 \
    exec node "$STACK/gateway/unified_server.js"
) >"$OUT/local-gw.log" 2>&1 &
GW_PID=$!
wait_port
run_arm local

# --- arm 2: frontier ----------------------------------------------------------
if [ -n "${GW_ENV:-}" ] && [ -f "$GW_ENV" ]; then
  # shellcheck disable=SC1090
  source "$GW_ENV"
fi
if [ -n "${ANTHROPIC_BASE_URL:-}" ] && [ -n "${ANTHROPIC_CUSTOM_HEADERS:-}" ]; then
  FRONTIER_HDR="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
  FRONTIER_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
  (
    common_env
    AUDIT_DB="$OUT/frontier.db" AXIS_SESSION=gpu-exp-frontier \
    HARNESS_IN_VM=0 GATEWAY_CHANNEL=0 \
    LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL" FRONTIER_MODEL="$FRONTIER_MODEL" \
    FRONTIER_AUTH_HEADER="$FRONTIER_HDR" FRONTIER_AUTH_KEY="$FRONTIER_KEY" \
    FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' \
      exec node "$STACK/gateway/unified_server.js"
  ) >"$OUT/frontier-gw.log" 2>&1 &
  GW_PID=$!
  wait_port
  run_arm frontier
else
  echo "== arm frontier skipped (set ANTHROPIC_BASE_URL / ANTHROPIC_CUSTOM_HEADERS, or GW_ENV) =="
fi

cat >"$OUT/meta.json" <<JSON
{"cpu":"$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)","n":$N,"idle_s":$IDLE_S,
 "max_tokens":$MAX_TOKENS,"interval_ms":$INTERVAL_MS,"local_model":"$LEMON_MODEL","frontier_model":"$FRONTIER_MODEL",
 "started_utc":"$(basename "$OUT" | sed 's/^out-//')"}
JSON
node "$HERE/analyze.mjs" "$OUT"
