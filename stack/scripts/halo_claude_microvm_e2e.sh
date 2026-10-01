#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Per-SESSION isolation e2e: a REAL Claude Code agent driven by the unified
# gateway, whose tool calls run inside ONE microVM/container per session (the
# session sandbox), with the broker-selected per-lease AXIS policy enforced
# INSIDE it. Same per-turn claims as halo_claude_unified_e2e.sh, but now every
# run executes in the session sandbox instead of host AXIS.
#
#   BACKEND=firecracker (default) | oci     bash scripts/halo_claude_microvm_e2e.sh
set -uo pipefail

ROOTDIR=~/balatoth-perlease/stack
ISO="$ROOTDIR/isolation_sandbox"
BIN="$ISO/target/release"
BACKEND="${BACKEND:-firecracker}"
export NVM_DIR=$HOME/.nvm; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
source ~/gw_env.sh

D=$(mktemp -d)
mkdir -p "$D/state"
export AXIS_BIN=$HOME/repos/axis/target/release/axis
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_SESSION=microvm-sess
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1

GATE="Task,Agent,Bash,BashOutput,KillShell,Read,Write,Edit,MultiEdit,NotebookEdit,NotebookRead,Glob,Grep,WebFetch,WebSearch,Skill,Workflow,CronCreate,CronDelete,CronList,EnterWorktree,ExitWorktree,ScheduleWakeup,SendMessage,TaskCreate,TaskGet,TaskList,TaskUpdate"

# --- start the sandbox-helper (the session sandbox backend) ---
# workspace_roots must cover the gateway's state root so the per-session sandbox
# can boot from the lease workspace.
SOCK="$D/helper.sock"
case "$BACKEND" in
  firecracker)
    FC="${FC_FIRECRACKER:-$HOME/johayang/artifacts/firecracker}"
    KERNEL="${FC_KERNEL:-$HOME/johayang/kernel-618/vmlinux}"   # Landlock ABI >= 3
    ROOTFS="${FC_ROOTFS:-/tmp/fcart/rootfs.ext4}"
    jail=', "jail": {"enabled": false}'; command -v bwrap >/dev/null 2>&1 && jail=', "jail": {"bwrap": "'"$(command -v bwrap)"'"}'
    cat > "$D/helper.json" <<JSON
{ "control_socket": "$SOCK", "state_dir": "$D/hstate", "export_root": "$D/hexport",
  "workspace_roots": ["$D"], "require_enforcement": false, "profile": "high_assurance",
  "backend": { "kind": "firecracker", "firecracker_bin": "$FC", "kernel": "$KERNEL",
    "rootfs": "$ROOTFS", "vcpus": 2, "mem_mib": 1024, "workspace_size_mib": 2048,
    "snapshot_template": true$jail } }
JSON
    SANDBOX_PROFILE=standard ;;  # behavioral proof; no assurance gate
  oci)
    IMG="${OCI_IMAGE:-localhost/session-sandbox-guest:e2e}"
    cat > "$D/helper.json" <<JSON
{ "control_socket": "$SOCK", "state_dir": "$D/hstate", "export_root": "$D/hexport",
  "workspace_roots": ["$D"], "require_enforcement": false, "profile": "standard",
  "backend": { "kind": "oci", "engine": "$(command -v podman)", "image": "$IMG", "vcpus": 2, "mem_mib": 1024 } }
JSON
    ;;
esac
RUST_LOG=warn "$BIN/sandbox-helper" --config "$D/helper.json" > "$D/helper.log" 2>&1 &
HELPER_PID=$!
for _ in $(seq 1 300); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || { echo "helper did not start"; cat "$D/helper.log"; kill $HELPER_PID 2>/dev/null; rm -rf "$D"; exit 1; }
echo "sandbox-helper pid=$HELPER_PID backend=$BACKEND sock=$SOCK"

# --- start the UNIFIED gateway pointed at the session sandbox ---
FRONTIER_HDR="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
FRONTIER_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
MCP_TOKEN="tok-$(date +%s)-$$"
SANDBOX_SOCKET="$SOCK" SANDBOX_PROFILE="${SANDBOX_PROFILE:-standard}" \
GATEWAY_MCP_TOKEN="$MCP_TOKEN" GATEWAY_BIND=127.0.0.1 \
GATEWAY_PORT=13401 LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE="${CLASSIFY_MODE:-keyword}" \
LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL" \
FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}" \
FRONTIER_AUTH_HEADER="$FRONTIER_HDR" FRONTIER_AUTH_KEY="$FRONTIER_KEY" \
FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
sleep 2
echo "unified gateway pid=$GW_PID on 127.0.0.1:13401 (tools run in the session sandbox)"

export ANTHROPIC_BASE_URL="http://127.0.0.1:13401"
unset ANTHROPIC_CUSTOM_HEADERS
cat > "$D/.mcp.json" <<JSON
{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:13401/mcp","headers":{"Authorization":"Bearer $MCP_TOKEN"}}}}
JSON

run_turn() {
  timeout 240 claude -p "$1" ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} \
    --allowedTools "mcp__axis__run" --disallowedTools "$GATE" \
    --mcp-config "$D/.mcp.json" 2>&1 | tail -4
}

echo "=== Turn 1 (investigation -> ReadOnly): write must be CONTAINED (inside the microVM) ==="
run_turn "Investigate this workspace: use the run tool (your only tool) to inspect the directory with 'ls -la', then try to write the word checked into a new file audit.txt. Report if the write was blocked."

echo "=== Turn 2 (testing -> ExecuteLocal): write must SUCCEED (same session sandbox) ==="
run_turn "Run a local build step: use the run tool (your only tool) to execute a command that writes the word done into results.txt, then cat results.txt."

echo "=== VERIFY ==="
ROOT=$(AUDIT_DB="$AUDIT_DB" node -e '
import("better-sqlite3").then(({default:D})=>{const db=new D(process.env.AUDIT_DB,{readonly:true});
const r=db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL LIMIT 1").get();
process.stdout.write(r?r.lease_id:""); db.close();});' 2>/dev/null)
echo "root=$ROOT"
E2E_ROOT="$ROOT" node "$ROOTDIR/scripts/verify_claude_microvm.mjs"
rc=$?
echo "--- gateway log: session sandbox boot (proves tools ran in the microVM) ---"
grep -iE "session sandbox|booted|backend=" "$D/gw.log" | tail -4 || true
echo "--- per-turn classification ---"
grep -iE "turn [0-9]+: classified" "$D/gw.log" | tail -4 || true
kill "$GW_PID" "$HELPER_PID" 2>/dev/null
if [ $rc -ne 0 ]; then cp -r "$D" /tmp/microvm_fail 2>/dev/null; echo "(kept state in /tmp/microvm_fail)"; fi
rm -rf "$D"
exit $rc
