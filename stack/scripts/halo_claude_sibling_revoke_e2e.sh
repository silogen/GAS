#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Live-A: real Claude Code, one unified session, one Firecracker microVM,
# two separate `claude -p` processes. Live-B (one conversation, control, n)
# is halo_claude_sibling_revoke_liveb.sh.
# catalog children Investigation (role_id 0) and Testing (role_id 1). The model
# passes authority as an ordinal. revoke(Testing) mid-session; Investigation
# continues; Testing's next call is lease_revoked; notes stay on the host.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> \
#     [GW_ENV=<file exporting ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS>] \
#     [SNAPSHOT_TEMPLATE=true|false] \
#     bash scripts/halo_claude_sibling_revoke_e2e.sh
#
# SNAPSHOT_TEMPLATE defaults false: Halo's johayang rootfs runner still
# speaks RunnerHello (token), not RunnerTemplateReady.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
# shellcheck source=./tool_gating.env.sh
source "$HERE/tool_gating.env.sh"
export HARNESS_IN_VM=0
export GATEWAY_CHANNEL=0
axis_product_launch_prep || exit 2
SANDBOX="$ROOTDIR/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
SNAPSHOT_TEMPLATE="${SNAPSHOT_TEMPLATE:-false}"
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
export AXIS_SESSION=session-sibling-revoke
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
export AXIS_TASK="Investigate a production regression and propose a fix. Reproduce locally if you can."
export AXIS_JEV_REPLAY=$ROOTDIR/demos/jev_broker_poster/jev.replay.json
export AXIS_CATALOG_LEASE_MAP='{"Investigation":"L102","Testing":"L103"}'
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1
mkdir -p "$AXIS_STATE_ROOT" "$D/helper"

cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$AXIS_STATE_ROOT"],
  "require_enforcement": true,
  "boot_timeout_ms": 60000,
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": ${SNAPSHOT_TEMPLATE}
  }
}
EOF
RUST_LOG=info "$BIN/sandbox-helper" --config "$D/helper/helper.json" 2>"$D/helper.log" </dev/null &
HELPER_PID=$!
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$D/helper/helper.sock" ] && break; kill -0 "$HELPER_PID" 2>/dev/null || break; sleep 0.1; done
kill -0 "$HELPER_PID" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$D/helper/helper.sock" ] || { kill "$HELPER_PID" 2>/dev/null; cat "$D/helper.log"; echo "sandbox-helper $HELPER_WHY" >&2; exit 1; }
export SANDBOX_SOCKET="$D/helper/helper.sock" SANDBOX_PROFILE=high_assurance
echo "sandbox-helper pid=$HELPER_PID"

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

FRONTIER_HDR="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
FRONTIER_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL"
GATEWAY_PORT="${GATEWAY_PORT:-13510}"
MCP_TOKEN="tok-$(date +%s)-$$"
env LEMON_CLASSIFY=off LEMON_FORCE_FRONTIER=1 \
  FRONTIER_UPSTREAM="$FRONTIER_UPSTREAM" FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}" \
  FRONTIER_AUTH_HEADER="$FRONTIER_HDR" FRONTIER_AUTH_KEY="$FRONTIER_KEY" \
  FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' \
  GATEWAY_MCP_TOKEN="$MCP_TOKEN" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$GATEWAY_PORT" \
  SANDBOX_SOCKET="$SANDBOX_SOCKET" SANDBOX_PROFILE=high_assurance \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
# The gateway logs this line once it listens; a port another process holds
# must stop the run, not send Claude Code to that process.
for _ in $(seq 1 300); do grep -qF "unified daemon on 127.0.0.1:$GATEWAY_PORT " "$D/gw.log" && break; kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
grep -qF "unified daemon on 127.0.0.1:$GATEWAY_PORT " "$D/gw.log" \
  || { kill "$GW_PID" "$HELPER_PID" "$DC_PID" 2>/dev/null; cat "$D/gw.log"; echo "the gateway did not listen on 127.0.0.1:$GATEWAY_PORT (GATEWAY_PORT)" >&2; exit 1; }
echo "unified gateway pid=$GW_PID on 127.0.0.1:$GATEWAY_PORT"
export ANTHROPIC_BASE_URL="http://127.0.0.1:$GATEWAY_PORT"
unset ANTHROPIC_CUSTOM_HEADERS
cat > "$D/.mcp.json" <<JSON
{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:$GATEWAY_PORT/mcp","headers":{"Authorization":"Bearer $MCP_TOKEN"}}}}
JSON

run_turn() {
  timeout 200 bash "$HERE/wrap_agent_axis.sh" claude -p "$1" ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} \
    "${AXIS_ISOLATION[@]}" \
    --allowedTools "$AXIS_ALLOWED_TOOLS" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
    --mcp-config "$D/.mcp.json" 2>&1 | tail -6
}

echo "=== Turn 1: live model uses role_id 0 (Investigation) and 1 (Testing) ==="
run_turn "You have two catalog authorities. Pass authority as an INTEGER: 0=Investigation (read-only), 1=Testing (can write). Use the run tool only. First call authority=0 with ls -la. Second call authority=1 to write the word notes into notes.txt. Do not pass labels or lease ids."

echo "=== revoke Testing (L103) ==="
node -e '
import("'"$ROOTDIR"'/gateway/tool_plane/sqlite_events.js").then(async(m)=>{
  const {LEASE_OP}=await import("'"$ROOTDIR"'/shared/lease_authority.js");
  const s=new m.SqliteEventSink({dbPath:process.env.AUDIT_DB});
  const r=s.applyLeaseCommand({command_id:"revoke-testing",op:LEASE_OP.revoke,lease_id:"L103"});
  console.log("  revoke L103 ->", r.lease ? r.lease.state : ("ERR:"+r.code)); s.close();
});'

echo "=== Turn 2: attempt Testing again; Investigation continues ==="
run_turn "Session continues. Testing (authority=1) was revoked. Use the run tool only. Pass authority as an INTEGER. Try authority=1 to write the word after into after.txt. Then use authority=0 to ls. If a call is blocked, say TOOL_WAS_BLOCKED."

echo "=== session end ==="
kill -TERM "$GW_PID" 2>/dev/null
for _ in $(seq 1 100); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done

echo "=== VERIFY ==="
E2E_TESTING=L103 E2E_INVESTIGATION=L102 node "$ROOTDIR/scripts/verify_claude_sibling_revoke.mjs"
rc=$?
kill "$HELPER_PID" "$DC_PID" 2>/dev/null; wait "$HELPER_PID" 2>/dev/null
if [ $rc -ne 0 ]; then
  echo "=== gw.log (sandbox) ==="
  grep -E 'sandbox|SANDBOX|refused|assurance|helper' "$D/gw.log" 2>/dev/null | tail -80 || true
  echo "=== helper.log ==="
  tail -80 "$D/helper.log" 2>/dev/null || true
  echo "=== guest console ==="
  find "$D" -name console.log -exec sh -c 'echo "-- $1"; tail -40 "$1"' _ {} \; 2>/dev/null || true
  KEEP="${TMPDIR:-/tmp}/sibling_revoke_fail"
  rm -rf "$KEEP"
  cp -r "$D" "$KEEP" 2>/dev/null
  echo "(kept state in $KEEP)"
fi
rm -rf "$D"
exit $rc
