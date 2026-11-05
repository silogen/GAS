#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Run the example-trace scenarios and keep one ledger per scenario.
#
#   source stack/platforms/halo/env.sh
#   bash stack/scripts/example_traces/run.sh <out dir> [s3 s4 s6 s7]
#
# Frontier scenarios read the frontier settings smoke.sh reads:
# FRONTIER_UPSTREAM, FRONTIER_AUTH_HEADER, FRONTIER_AUTH_KEY (or GATEWAY_KEY),
# FRONTIER_MODEL. A scenario whose dependency is missing is skipped.
# Identities default to neutral names; AXIS_USER, AXIS_TENANT, AXIS_DEVICE_ID
# override them. See README.md here for the scenarios and the package layout.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/../.." && pwd)"
OUT="${1:?usage: run.sh <out dir> [s3 s4 s6 s7]}"; shift
SCEN=("$@"); [ ${#SCEN[@]} -gt 0 ] || SCEN=(s3 s4 s6 s7)
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"

export AXIS_USER="${AXIS_USER:-deskside-user}" AXIS_TENANT="${AXIS_TENANT:-deskside-tenant}"
export AXIS_DEVICE_ID="${AXIS_DEVICE_ID:-deskside-01}"
PORT="${TRACE_PORT:-13471}"
LEMON_UPSTREAM="${LEMON_UPSTREAM:-http://127.0.0.1:${LEMONADE_PORT:-13305}}"
LOCAL_MODEL="$(curl -sf -m 3 "$LEMON_UPSTREAM/api/v1/health" 2>/dev/null \
  | python3 -c 'import json,sys; print(json.load(sys.stdin).get("model_loaded") or "")' 2>/dev/null)"

: "${FRONTIER_AUTH_KEY:=${GATEWAY_KEY:-}}"
FRONTIER_UPSTREAM="${FRONTIER_UPSTREAM:-https://api.anthropic.com}"
FRONTIER_AUTH_HEADER="${FRONTIER_AUTH_HEADER:-x-api-key}"
FRONTIER_MODEL="${FRONTIER_MODEL:-claude-sonnet-4.6}"
export FRONTIER_AUTH_KEY FRONTIER_UPSTREAM FRONTIER_AUTH_HEADER FRONTIER_MODEL
HAVE_KEY=0; [ -n "$FRONTIER_AUTH_KEY" ] && HAVE_KEY=1
HAVE_VM=0
[ -r /dev/kvm ] && [ -w /dev/kvm ] && [ -x "${MICROVM_ARTIFACTS:-/nonexistent}/firecracker" ] && HAVE_VM=1

skip() { echo "== $1: SKIP ($2)"; }
cpdb() { python3 -c 'import sqlite3,sys; d=sqlite3.connect(sys.argv[2]); sqlite3.connect(sys.argv[1]).backup(d); d.close()' "$1" "$2"; }

# The Claude Code e2e scripts take the frontier as ANTHROPIC_BASE_URL plus
# ANTHROPIC_CUSTOM_HEADERS. In s4 Claude Code talks to the local gateway,
# which adds the real key; s3 sends it straight to the frontier.
claude_e2e() { # script ledger log [env...]
  local script="$1" ledger="$2" log="$3"; shift 3
  local work; work="$(mktemp -d)"
  ( cd "$work" && export ANTHROPIC_BASE_URL="$FRONTIER_UPSTREAM" \
      ANTHROPIC_CUSTOM_HEADERS="$FRONTIER_AUTH_HEADER: $FRONTIER_AUTH_KEY" ANTHROPIC_API_KEY=gateway-local \
      CLAUDE_MODEL="$FRONTIER_MODEL" KEEP_LEDGER="$ledger" "$@" \
    && bash "$STACK/scripts/$script" ) 2>&1 | tee "$log"
  local rc=$?
  rm -rf "$work"
  return "$rc"
}

gateway() { # with_key(0|1) session ledger log [env...]
  local with_key="$1" session="$2" ledger="$3" log="$4"; shift 4
  GW_TOKEN="tok-$(python3 -c 'import secrets; print(secrets.token_hex(12))')"
  (
    unset ANTHROPIC_API_KEY ANTHROPIC_CUSTOM_HEADERS ANTHROPIC_BASE_URL GATEWAY_KEY
    [ "$with_key" = 1 ] || unset FRONTIER_AUTH_KEY
    export AUDIT_DB="$ledger" AXIS_SESSION="$session" GATEWAY_PORT="$PORT" GATEWAY_BIND=127.0.0.1 \
      HARNESS_IN_VM=0 GATEWAY_CHANNEL=0 \
      GATEWAY_MCP_TOKEN="$GW_TOKEN" AXIS_POLICY="$STACK/platforms/halo/axis-policy-readonly.yaml" \
      LEMON_UPSTREAM="$LEMON_UPSTREAM" LEMON_MODEL="$LOCAL_MODEL" LEMON_TRANSLATE_LOCAL=1 \
      LEMON_CLASSIFY_MODE=keyword DEVICE_SAMPLE_INTERVAL_MS=1000 \
      FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' "$@"
    exec bash "$STACK/gateway/run_unified.sh"
  ) >>"$log" 2>&1 &
  GW=$!
  for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && return 0; sleep 0.1; done
  echo "gateway did not start; see $log" >&2; return 1
}
stop_gateway() { [ -n "${GW:-}" ] && { kill "$GW" 2>/dev/null; wait "$GW" 2>/dev/null; }; GW=""; }
trap 'stop_gateway; [ "${started:-0}" = 1 ] && bash "$STACK/platforms/halo/start_router.sh" --stop >/dev/null 2>&1' EXIT
trap 'exit 143' INT TERM
drive() { DRIVE_MCP_TOKEN="$GW_TOKEN" node "$HERE/drive.mjs" --port "$PORT" --turns "$1"; }

RC=0
for s in "${SCEN[@]}"; do
  case $s in
  s3)
    [ $HAVE_KEY = 1 ] || { skip s3 "no frontier key"; continue; }
    d="$OUT/s3-revoke-midtask"; rm -rf "$d"; mkdir -p "$d"
    claude_e2e halo_claude_revoke_e2e.sh "$d/ledger.db" "$d/run.log" || RC=1 ;;
  s4)
    [ $HAVE_KEY = 1 ] || { skip s4 "no frontier key"; continue; }
    [ $HAVE_VM = 1 ] || { skip s4 "no /dev/kvm or MICROVM_ARTIFACTS"; continue; }
    d="$OUT/s4-session-microvm"; rm -rf "$d"; mkdir -p "$d"
    claude_e2e halo_claude_session_microvm_e2e.sh "$d/ledger.db" "$d/run.log" TMPDIR=/tmp ARTIFACTS="$MICROVM_ARTIFACTS" || RC=1 ;;
  s6)
    d="$OUT/s6-admission-refused"; rm -rf "$d"; mkdir -p "$d"
    w="$(mktemp -d)"
    bash "$STACK/scripts/admission_demo.sh" "$w" 2>&1 | tee "$d/run.log" || RC=1
    [ -f "$w/audit.db" ] && cpdb "$w/audit.db" "$d/ledger.db"; rm -rf "$w" ;;
  s7)
    [ -n "$LOCAL_MODEL" ] || { skip s7 "no Lemonade model at $LEMON_UPSTREAM"; continue; }
    out="$(bash "$STACK/platforms/halo/start_router.sh" 2>&1)"
    url="$(sed -n 's/^SEMANTIC_ROUTER_URL=//p' <<<"$out" | tail -1)"
    [ -n "$url" ] || { skip s7 "router did not start (installed by ./install.sh)"; continue; }
    started=1; grep -q "already running" <<<"$out" && started=0
    d="$OUT/s7-router-mix-fallback"; rm -rf "$d"; mkdir -p "$d"
    R=(LEMON_ROUTER=on SEMANTIC_ROUTER_URL="$url" LEMON_ROUTER_CLASSIFY_INPUT=last_user)
    if [ $HAVE_KEY = 1 ]; then
      echo "== session A: router on, frontier key present ==" | tee "$d/run.log"
      { gateway 1 example-router-mix "$d/ledger.db" "$d/gateway.log" "${R[@]}" \
        && drive "$HERE/turns/s7.json" | tee -a "$d/run.log"; } || RC=1; stop_gateway
    fi
    echo "== session B: router on, no frontier key ==" | tee -a "$d/run.log"
    { gateway 0 example-router-nokey "$d/ledger.db" "$d/gateway.log" "${R[@]}" \
      && drive "$HERE/turns/s7.json" | tee -a "$d/run.log"; } || RC=1; stop_gateway
    [ "$started" = 1 ] && bash "$STACK/platforms/halo/start_router.sh" --stop >/dev/null; started=0 ;;
  *) echo "unknown scenario $s" >&2; RC=1 ;;
  esac
done
echo "ledgers in $OUT; package them with: bash $HERE/export.sh $OUT <package dir>"
exit "$RC"
