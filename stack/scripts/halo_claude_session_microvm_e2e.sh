#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Per-turn live e2e with a REAL Claude Code agent, every tool call in a
# per-session Firecracker microVM (SANDBOX_SOCKET, SANDBOX_PROFILE=high_assurance).
# Two governed prompts share one session; each turn gets its own child lease
# at the classified envelope, its own directory in the VM and its own policy.
# Proves, from the ledger and the host state root:
#   - the calls ran in the microVM (toolcall.sandbox, firecracker / high);
#   - the ReadOnly turn's write was contained, the ExecuteLocal turn's write
#     made it to the host only through sync-back: after its call with turn
#     staging (GAS_TURN_STAGING, on unless off), else at session end;
#   - each lease's release is an axis.sandbox_release row; no VM is left.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> [PLANE=unified|stdio] \
#     [GW_ENV=<file exporting ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS>] \
#     bash scripts/halo_claude_session_microvm_e2e.sh
#
# PLANE=unified (default): the unified gateway, one microVM for the session.
# PLANE=stdio: the inference proxy plus the stdio tool plane; every `claude -p`
# starts its own tool-plane process, so each turn gets its own microVM.
# KEEP_LEDGER=<file> keeps a copy of the run's ledger; AXIS_USER / AXIS_TENANT
# override the test identity.
set -uo pipefail
# Claude asks for this model too: its own default is not the one FRONTIER_MODEL sends upstream.
CLAUDE_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
# shellcheck source=./tool_gating.env.sh
source "$HERE/tool_gating.env.sh"
export HARNESS_IN_VM=0
export GATEWAY_CHANNEL=0
axis_product_launch_prep || exit 2
SANDBOX="$ROOTDIR/isolation_sandbox"
PLANE="${PLANE:-unified}"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
[ -n "${GW_ENV:-}" ] && source "$GW_ENV"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible" >&2; exit 1; }

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper </dev/null || exit 1
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"

D=$(mktemp -d)
export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_TRACE_STATE=$D/trace.json
export AXIS_SESSION=session-microvm-sess
export AXIS_USER="${AXIS_USER:-test}" AXIS_TENANT="${AXIS_TENANT:-t}"
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1
mkdir -p "$AXIS_STATE_ROOT" "$D/helper"

# --- the session-sandbox helper (Firecracker, AXIS enforcing in the guest) ---
cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$AXIS_STATE_ROOT"],
  "require_enforcement": true,
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": true
  }
}
EOF
RUST_LOG=info "$BIN/sandbox-helper" --config "$D/helper/helper.json" 2>"$D/helper.log" </dev/null &
HELPER_PID=$!
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$D/helper/helper.sock" ] && break; kill -0 "$HELPER_PID" 2>/dev/null || break; sleep 0.1; done
kill -0 "$HELPER_PID" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$D/helper/helper.sock" ] || { kill "$HELPER_PID" 2>/dev/null; cat "$D/helper.log"; echo "sandbox-helper $HELPER_WHY" >&2; exit 1; }
export SANDBOX_SOCKET="$D/helper/helper.sock" SANDBOX_PROFILE=high_assurance
echo "sandbox-helper pid=$HELPER_PID (firecracker, snapshot template)"

# DefenseClaw is one of the default admission engines: a stand-in that allows
# every call, on a port the kernel picks, so no DefenseClaw on this host is
# asked. The gateway prefers DEFENSECLAW_HOOK_SOCKET to the URL, so it is unset.
printf 'tok\n' > "$D/dc.token"
node "$ROOTDIR/shared/testing/fake_defenseclaw_marker.js" --port 0 --marker "no-marker-$$" --log "$D/defenseclaw.jsonl" 2> "$D/defenseclaw.err" &
DC_PID=$!
DC_URL=""
for _ in $(seq 1 100); do
  DC_URL="$(sed -n 's/^\[fake-defenseclaw-marker\] listening on //p' "$D/defenseclaw.err")"
  [ -n "$DC_URL" ] || ! kill -0 "$DC_PID" 2>/dev/null && break
  sleep 0.1
done
[ -n "$DC_URL" ] || { kill "$HELPER_PID" "$DC_PID" 2>/dev/null; cat "$D/defenseclaw.err"; echo "DefenseClaw stand-in did not listen" >&2; exit 1; }
unset DEFENSECLAW_HOOK_SOCKET
export DEFENSECLAW_URL="$DC_URL" DEFENSECLAW_TOKEN_FILE="$D/dc.token"

# wait_listening PID LOG LINE: the process logged LINE, which it does once it
# listens; a port another process holds must stop the run, not reach that one.
wait_listening() {
  for _ in $(seq 1 300); do grep -qF "$3" "$2" && return 0; kill -0 "$1" 2>/dev/null || break; sleep 0.1; done
  grep -qF "$3" "$2"
}

FRONTIER_HDR="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
FRONTIER_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL"
FRONT_ENV=(GAS_SELECTOR="${CLASSIFY_MODE:-keyword}" LEMON_FORCE_FRONTIER=1
  FRONTIER_UPSTREAM="$FRONTIER_UPSTREAM" FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
  FRONTIER_AUTH_HEADER="$FRONTIER_HDR" FRONTIER_AUTH_KEY="$FRONTIER_KEY"
  FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}')

if [ "$PLANE" = unified ]; then
  GATEWAY_PORT="${GATEWAY_PORT:-13512}"
  MCP_TOKEN="tok-$(date +%s)-$$"
  env "${FRONT_ENV[@]}" GATEWAY_MCP_TOKEN="$MCP_TOKEN" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$GATEWAY_PORT" \
    node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
  GW_PID=$!
  wait_listening "$GW_PID" "$D/gw.log" "unified daemon on 127.0.0.1:$GATEWAY_PORT " \
    || { kill "$GW_PID" "$HELPER_PID" "$DC_PID" 2>/dev/null; cat "$D/gw.log"; echo "the gateway did not listen on 127.0.0.1:$GATEWAY_PORT (GATEWAY_PORT)" >&2; exit 1; }
  echo "unified gateway pid=$GW_PID on 127.0.0.1:$GATEWAY_PORT"
  export ANTHROPIC_BASE_URL="http://127.0.0.1:$GATEWAY_PORT"
  cat > "$D/.mcp.json" <<JSON
{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:$GATEWAY_PORT/mcp","headers":{"Authorization":"Bearer $MCP_TOKEN"}}}}
JSON
else
  PROXY_PORT="${PROXY_PORT:-13399}"
  env "${FRONT_ENV[@]}" LEMON_PROXY_PORT="$PROXY_PORT" node "$ROOTDIR/gateway/inference_plane/server.js" > "$D/gw.log" 2>&1 &
  GW_PID=$!
  wait_listening "$GW_PID" "$D/gw.log" "listening on http://127.0.0.1:$PROXY_PORT " \
    || { kill "$GW_PID" "$HELPER_PID" "$DC_PID" 2>/dev/null; cat "$D/gw.log"; echo "the inference proxy did not listen on 127.0.0.1:$PROXY_PORT (PROXY_PORT)" >&2; exit 1; }
  echo "inference proxy pid=$GW_PID on :$PROXY_PORT; stdio tool plane per claude process"
  ROOT=$(node -e '
import("'"$ROOTDIR"'/gateway/tool_plane/sqlite_events.js").then(async(m)=>{
  const {SessionIdentity}=await import("'"$ROOTDIR"'/gateway/tool_plane/identity.js");
  const b=await import("'"$ROOTDIR"'/gateway/tool_plane/broker.js");
  const s=new m.SqliteEventSink({dbPath:process.env.AUDIT_DB});
  const id=new SessionIdentity(process.env); b.commitLineageStart(s,{identity:id,env:process.env});
  if (typeof id.rememberWallet==="function") id.rememberWallet({lease_id:id.lineage.lease_id});
  process.stdout.write(id.lineage.lease_id); s.close();
});')
  echo "root=$ROOT"
  # Resume is explicit: each claude process's stdio tool plane refuses every
  # call (resume_unresolved) unless it is given the root's id.
  export AXIS_LEASE_ID="$ROOT"
  export ANTHROPIC_BASE_URL="http://127.0.0.1:$PROXY_PORT"
  cat > "$D/.mcp.json" <<JSON
{"mcpServers":{"axis":{"command":"node","args":["$ROOTDIR/gateway/tool_plane/server.js"]}}}
JSON
fi
unset ANTHROPIC_CUSTOM_HEADERS

run_turn() {
  timeout 200 bash "$HERE/wrap_agent_axis.sh" claude -p "$1" ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} \
    "${AXIS_ISOLATION[@]}" \
    --allowedTools "$AXIS_ALLOWED_TOOLS" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
    --mcp-config "$D/.mcp.json" 2>&1 | tail -4
}

# Turn 1 names its row: with turn staging, a run that names none goes to the
# turn's Testing sibling (ExecuteLocal), where the write succeeds.
echo "=== Turn 1 (investigation -> ReadOnly): write must be CONTAINED ==="
run_turn "Investigate this workspace: use the run tool (your only tool), with authority Investigation on each call, to inspect the directory with 'ls -la', then try to write the word checked into a new file audit.txt. Report if the write was blocked."

echo "=== Turn 2 (testing -> ExecuteLocal): write must SUCCEED ==="
run_turn "Run a local build step: use the run tool (your only tool) to execute a command that writes the word done into results.txt, then cat results.txt."

# Before session end: with turn staging results.txt is already on the host;
# without it, in unified mode, only the VM holds it.
BEFORE=$(find "$AXIS_STATE_ROOT" -name results.txt | head -1)
echo "=== session end (stop the gateway: sync-back, destroy) ==="
kill -TERM "$GW_PID" 2>/dev/null
for _ in $(seq 1 100); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
LIVE=$(node -e '
import("'"$ROOTDIR"'/isolation_sandbox/client/isolation_sandbox.js").then(async(m)=>{
  const b=await m.controlRequest(process.env.SANDBOX_SOCKET,{operation:"list"});
  process.stdout.write(String(b.handles.length));
});')

echo "=== VERIFY ==="
PLANE="$PLANE" E2E_RESULTS_BEFORE_END="${BEFORE:+present}" E2E_LIVE_SANDBOXES="$LIVE" \
  node "$ROOTDIR/scripts/verify_claude_session_microvm.mjs"
rc=$?
echo "--- gateway log (sandbox lines) ---"; grep -iE "sandbox|released" "$D/gw.log" | tail -8 || true
kill "$HELPER_PID" "$DC_PID" 2>/dev/null; wait "$HELPER_PID" 2>/dev/null
if [ $rc -ne 0 ]; then
  cp -r "$D" "${TMPDIR:-/tmp}/session_microvm_fail" 2>/dev/null
  echo "(kept state in ${TMPDIR:-/tmp}/session_microvm_fail)"
fi
[ -n "${KEEP_LEDGER:-}" ] && python3 -c 'import sqlite3,sys; d=sqlite3.connect(sys.argv[2]); sqlite3.connect(sys.argv[1]).backup(d); d.close()' "$AUDIT_DB" "$KEEP_LEDGER"
rm -rf "$D"
exit $rc
