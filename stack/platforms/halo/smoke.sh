#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# smoke.sh — the unified gateway end to end, once per switch setting. Each
# scenario starts its own gateway through gateway/run_unified.sh (so the
# policy pins are checked), sends a governed `run` over /mcp through real AXIS
# and inference over /v1/messages, and checks the ledger.
#
#   source stack/platforms/halo/env.sh
#   bash stack/platforms/halo/smoke.sh
#
# Scenarios, each skipped when what it needs is missing:
#   local      router off, Lemonade                     needs Lemonade with a model loaded
#   router     router on: easy -> local, hard -> claude-* needs the router from ./install.sh
#   frontier   LEMON_FORCE_FRONTIER=1                    needs a frontier key
#
# Frontier access (never printed): FRONTIER_UPSTREAM (https://api.anthropic.com),
# FRONTIER_AUTH_HEADER (x-api-key), FRONTIER_AUTH_KEY or GATEWAY_KEY,
# FRONTIER_MODEL (claude-opus-4-8). ANTHROPIC_BASE_URL plus
# ANTHROPIC_CUSTOM_HEADERS="<header>: <key>" also work.
# Other env: SMOKE_PORT (13470), SCENARIOS ("local router frontier").
# Exit status: 0 when every setting run passed, 1 when one failed, 2 when every
# setting was skipped.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HALO_DIR/../.." && pwd)"
source "$HALO_DIR/env.sh"
source "$HALO_DIR/netfs.sh"
PORT="${SMOKE_PORT:-13470}"
SCENARIOS="${SCENARIOS:-local router frontier}"
OUT="$HALO_TOOLS/smoke/$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$OUT"
LEMON_UPSTREAM="${LEMON_UPSTREAM:-http://127.0.0.1:$LEMONADE_PORT}"

if [ -z "${FRONTIER_AUTH_KEY:-}${GATEWAY_KEY:-}" ] && [ -n "${ANTHROPIC_CUSTOM_HEADERS:-}" ]; then
  export FRONTIER_AUTH_HEADER="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
  export FRONTIER_AUTH_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
fi
[ -z "${FRONTIER_UPSTREAM:-}" ] && [ -n "${ANTHROPIC_BASE_URL:-}" ] && export FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL"
# ANTHROPIC_API_KEY is an Anthropic key: only send it as x-api-key, as the proxy does.
[ -z "${FRONTIER_AUTH_KEY:-}${GATEWAY_KEY:-}" ] && [ -n "${ANTHROPIC_API_KEY:-}" ] \
  && [ "${FRONTIER_AUTH_HEADER:-x-api-key}" = x-api-key ] && export FRONTIER_AUTH_KEY="$ANTHROPIC_API_KEY"
frontier_ready=0; [ -n "${FRONTIER_AUTH_KEY:-}${GATEWAY_KEY:-}" ] && frontier_ready=1
[ -n "${FRONTIER_EXTRA_HEADERS:-}" ] || export FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}'

LOCAL_MODEL="$(curl -sf -m 3 "$LEMON_UPSTREAM/api/v1/health" 2>/dev/null \
  | python3 -c 'import json,sys; print(json.load(sys.stdin).get("model_loaded") or "")' 2>/dev/null)"

GW_PID=""; ROUTER_STARTED=0; DC_STARTED=0
cleanup(){
  [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null && wait "$GW_PID" 2>/dev/null; GW_PID=""
  [ "$ROUTER_STARTED" = 1 ] && bash "$HALO_DIR/start_router.sh" --stop >/dev/null
}
finish(){
  cleanup
  [ "$DC_STARTED" = 1 ] && bash "$HALO_DIR/start_defenseclaw.sh" --stop >/dev/null
}
trap finish EXIT

# Admission asks DefenseClaw and the AMD rules (GAS_POLICY_ENGINES, both by
# default), and a gateway refuses every command while DefenseClaw does not
# answer. Start it for these runs if it isn't answering, and stop it after.
# The gateways ask the DefenseClaw checked here.
export DEFENSECLAW_URL="${DEFENSECLAW_URL:-http://127.0.0.1:${DC_PORT:-18970}}"
case ",${GAS_POLICY_ENGINES:-defenseclaw,amd}," in
  *,defenseclaw,*)
    if ! curl -sf -m 2 "$DEFENSECLAW_URL/health" >/dev/null 2>&1; then
      echo "== DefenseClaw is not answering: starting it (start_defenseclaw.sh) =="
      if ! out="$(bash "$HALO_DIR/start_defenseclaw.sh" 2>&1)"; then
        echo "$out"
        echo "DefenseClaw did not start; to smoke-test without it: GAS_POLICY_ENGINES=amd bash $0"
        exit 1
      fi
      netfs_show_warnings "$out"
      DC_STARTED=1
    fi ;;
esac

declare -A result
run_scenario(){ # NAME EXPECT [ENV...]
  local name=$1 expect=$2; shift 2
  local db="$OUT/$name.db" token; token="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  echo "== $name =="
  if ss -ltn 2>/dev/null | grep -q ":$PORT "; then echo "  port $PORT in use; set SMOKE_PORT"; result[$name]=FAIL; return; fi
  GATEWAY_MCP_TOKEN="$token" env AUDIT_DB="$db" AXIS_SESSION="smoke-$name" GATEWAY_PORT="$PORT" \
    HARNESS_IN_VM=0 GATEWAY_CHANNEL=0 \
    LEMON_UPSTREAM="$LEMON_UPSTREAM" LEMON_MODEL="$LOCAL_MODEL" LEMON_TRANSLATE_LOCAL=1 \
    GAS_SELECTOR=keyword DEVICE_SAMPLE_INTERVAL_MS=1000 \
    LEMON_ROUTER=off LEMON_FORCE_FRONTIER=0 "$@" \
    bash "$STACK/gateway/run_unified.sh" >"$OUT/$name.gateway.log" 2>&1 &
  GW_PID=$!
  local up=0
  for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && { up=1; break; }; sleep 0.1; done
  if [ "$up" = 0 ]; then echo "  gateway did not start; log: $OUT/$name.gateway.log"; tail -5 "$OUT/$name.gateway.log"; result[$name]=FAIL; cleanup; return; fi
  if SMOKE_MCP_TOKEN="$token" node "$HALO_DIR/smoke_client.mjs" --port "$PORT" --db "$db" --session "smoke-$name" \
       --model "${LOCAL_MODEL:-local}" --expect "$expect" --frontier-ready "$frontier_ready"; then
    result[$name]=PASS
  else result[$name]=FAIL; fi
  kill "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null; GW_PID=""
}

for s in $SCENARIOS; do
  case "$s" in
    local)
      [ -n "$LOCAL_MODEL" ] || { echo "== local == skipped: no Lemonade model at $LEMON_UPSTREAM"; result[local]=SKIP; continue; }
      run_scenario local local LEMON_ROUTER=off ;;
    router)
      [ -x "$ROUTER_REPO_DIR/bin/router" ] || { echo "== router == skipped: router not installed (./install.sh)"; result[router]=SKIP; continue; }
      [ -n "$LOCAL_MODEL" ] || { echo "== router == skipped: no Lemonade model"; result[router]=SKIP; continue; }
      out="$(bash "$HALO_DIR/start_router.sh")" || { echo "$out"; result[router]=FAIL; continue; }
      grep -q "already running" <<<"$out" || ROUTER_STARTED=1
      url="$(sed -n 's/^SEMANTIC_ROUTER_URL=//p' <<<"$out")"
      [ "$frontier_ready" = 1 ] || echo "  (no frontier key: hard prompts are recorded as frontier decisions and served local)"
      run_scenario router router LEMON_ROUTER=on SEMANTIC_ROUTER_URL="$url" LEMON_ROUTER_CLASSIFY_INPUT=last_user ;;
    frontier)
      [ "$frontier_ready" = 1 ] || { echo "== frontier == skipped: no frontier key"; result[frontier]=SKIP; continue; }
      run_scenario frontier frontier LEMON_FORCE_FRONTIER=1 ;;
    *) echo "unknown scenario $s"; result[$s]=FAIL ;;
  esac
done

echo; echo "== SUMMARY ($OUT) =="
rc=0 passed=0
for s in $SCENARIOS; do
  printf '  %-9s %s\n' "$s" "${result[$s]:-?}"
  case "${result[$s]:-}" in FAIL) rc=1 ;; PASS) passed=1 ;; esac
done
if [ "$rc" = 0 ] && [ "$passed" = 0 ]; then
  echo "  nothing was tested: every setting was skipped"
  rc=2
fi
exit $rc
