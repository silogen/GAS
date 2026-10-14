#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# start_router.sh — run the semantic router's classify API for the gateway.
#
#   bash stack/platforms/halo/start_router.sh           # start (background), print SEMANTIC_ROUTER_URL
#   bash stack/platforms/halo/start_router.sh --stop
#   bash stack/platforms/halo/start_router.sh --smoke   # start, classify one easy and one hard prompt, stop if it started it
#
# Then run the gateway with
#   LEMON_ROUTER=on SEMANTIC_ROUTER_URL=http://127.0.0.1:$ROUTER_API_PORT
#
# Env: ROUTER_API_PORT (18088), ROUTER_EXTPROC_PORT (18051),
#      ROUTER_METRICS_PORT (18190), ROUTER_CONFIG (tests/router_test/config.yaml).
set -uo pipefail

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HALO_DIR/env.sh"
ROUTER_API_PORT="${ROUTER_API_PORT:-18088}"
ROUTER_EXTPROC_PORT="${ROUTER_EXTPROC_PORT:-18051}"
ROUTER_METRICS_PORT="${ROUTER_METRICS_PORT:-18190}"
CONFIG="${ROUTER_CONFIG:-$(cd "$HALO_DIR/../../.." && pwd)/tests/router_test/config.yaml}"
RUN_DIR="$HALO_TOOLS/run"; mkdir -p "$RUN_DIR"
PIDFILE="$RUN_DIR/router.pid"; LOG="$RUN_DIR/router.log"
URL="http://127.0.0.1:$ROUTER_API_PORT"

stop(){
  [ -f "$PIDFILE" ] || return 0
  local pid; pid="$(cat "$PIDFILE")"
  kill "$pid" 2>/dev/null && for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  rm -f "$PIDFILE"
}

classify(){ # TEXT -> recommended model
  curl -sf -m 30 -X POST "$URL/api/v1/classify/intent" -H 'content-type: application/json' \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"text": sys.argv[1]}))' "$1")" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("recommended_model") or "")'
}

case "${1:-}" in
  --stop) stop; echo "router stopped"; exit 0 ;;
esac

[ -x "$ROUTER_REPO_DIR/bin/router" ] || { echo "router not built; run ./install.sh" >&2; exit 2; }
# The router writes router-runtime.json beside its config; keep that out of the checkout.
cp "$CONFIG" "$RUN_DIR/router-config.yaml" || { echo "cannot copy router config $CONFIG" >&2; exit 2; }
CONFIG="$RUN_DIR/router-config.yaml"

started=0
if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "router already running (pid $(cat "$PIDFILE"))"
else
  if ss -ltn 2>/dev/null | grep -qE ":($ROUTER_API_PORT|$ROUTER_EXTPROC_PORT|$ROUTER_METRICS_PORT) "; then
    echo "a router port is in use; set ROUTER_API_PORT / ROUTER_EXTPROC_PORT / ROUTER_METRICS_PORT" >&2; exit 2
  fi
  (
    cd "$ROUTER_REPO_DIR"
    export LD_LIBRARY_PATH="$PWD/candle-binding/target/release:$PWD/ml-binding/target/release:$PWD/nlp-binding/target/release${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    exec setsid ./bin/router -config="$CONFIG" -api-port="$ROUTER_API_PORT" \
      -port="$ROUTER_EXTPROC_PORT" -metrics-port="$ROUTER_METRICS_PORT"
  ) >"$LOG" 2>&1 </dev/null &
  echo $! > "$PIDFILE"; started=1
fi

# Embedding models take 30-60 s to load on first start.
ready=0
for _ in $(seq 1 90); do
  kill -0 "$(cat "$PIDFILE")" 2>/dev/null || { echo "router exited; log: $LOG" >&2; tail -20 "$LOG" >&2; rm -f "$PIDFILE"; exit 1; }
  [ -n "$(classify "what is the capital of France" 2>/dev/null)" ] && { ready=1; break; }
  sleep 2
done
[ "$ready" = 1 ] || { echo "router classify not ready after 180 s; log: $LOG" >&2; [ "$started" = 1 ] && stop; exit 1; }

if [ "${1:-}" = "--smoke" ]; then
  easy="$(classify "what is the capital of France")"
  hard="$(classify "Prove that the square root of 2 is irrational, showing every step.")"
  [ "$started" = 1 ] && stop
  echo "  easy -> $easy"; echo "  hard -> $hard"
  case "$hard" in claude-*) ;; *) echo "ROUTER SMOKE FAILED: hard prompt did not pick a frontier model" >&2; exit 1 ;; esac
  [ "$easy" != "$hard" ] || { echo "ROUTER SMOKE FAILED: both prompts picked $easy" >&2; exit 1; }
  echo "  ROUTER OK"; exit 0
fi

echo "router up (pid $(cat "$PIDFILE"), log $LOG)"
echo "SEMANTIC_ROUTER_URL=$URL"
