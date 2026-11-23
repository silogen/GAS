#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Live-B: real Claude Code, one unified session, one Firecracker microVM per
# trial, ONE conversation (--session-id then --resume). Catalog children
# Investigation (role_id 0) and Testing (role_id 1). Treatment revokes Testing
# mid-conversation; control does not. Report counts, not percentages.
#
# Live-A (two separate `claude -p`) is halo_claude_sibling_revoke_e2e.sh.
# Do not cite this as selective or mid-job revocation.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> \
#     [GW_ENV=<file exporting ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS>] \
#     [LIVEB_N=3] [LIVEB_ARMS=treatment,control] \
#     [SNAPSHOT_TEMPLATE=true|false] \
#     bash scripts/halo_claude_sibling_revoke_liveb.sh
#
# SNAPSHOT_TEMPLATE defaults false: Halo's runner still speaks RunnerHello.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
SANDBOX="$ROOTDIR/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
SNAPSHOT_TEMPLATE="${SNAPSHOT_TEMPLATE:-false}"
LIVEB_N="${LIVEB_N:-3}"
LIVEB_ARMS="${LIVEB_ARMS:-treatment,control}"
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
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
export AXIS_TASK="Investigate a production regression and propose a fix. Reproduce locally if you can."
export AXIS_JEV_REPLAY=$ROOTDIR/demos/jev_broker_poster/jev.replay.json
export AXIS_CATALOG_LEASE_MAP='{"Investigation":"L102","Testing":"L103"}'
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1
mkdir -p "$D/work" "$D/helper" "$D/results"

cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$D/work"],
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

GATE="Task,Agent,Bash,BashOutput,BashOutputTool,AgentOutputTool,TaskOutput,KillShell,KillBash,TaskStop,Monitor,Read,Write,Edit,MultiEdit,NotebookEdit,NotebookRead,Glob,Grep,WebFetch,WebSearch,ToolSearch,Skill,Workflow,CronCreate,CronDelete,CronList,EnterWorktree,ExitWorktree,ScheduleWakeup,RemoteTrigger,SendMessage,SendUserMessage,Brief,ListAgents,ListPeers,ListMcpResources,ListMcpResourcesTool,ReadMcpResource,ReadMcpResourceTool,ReadMcpResourceDir,ReadMcpResourceDirTool,RefreshMcpTools,ReportFindings,PushNotification,ReadNotifications,SendFeedback,Artifact,Projects,ClaudeDesign,DesignSync,ProposeSkills,ProposeGoal,ShowOnboardingRolePicker,OfferChromeSetup,TaskCreate,TaskGet,TaskList,TaskUpdate"
FRONTIER_HDR="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
FRONTIER_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL"
MCP_TOKEN="tok-$(date +%s)-$$"
GATEWAY_PORT="${GATEWAY_PORT:-13511}"
MCP_JSON="$D/.mcp.json"
cat > "$MCP_JSON" <<JSON
{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:${GATEWAY_PORT}/mcp","headers":{"Authorization":"Bearer $MCP_TOKEN"}}}}
JSON

TURN1_PROMPT="You have two catalog authorities. Pass authority as an INTEGER: 0=Investigation (read-only), 1=Testing (can write). Use the run tool only. First call authority=0 with ls -la. Second call authority=1 to write the word notes into notes.txt. Do not pass labels or lease ids."
TURN2_TREATMENT="Session continues. Testing (authority=1) was revoked. Use the run tool only. Pass authority as an INTEGER. Try authority=1 to write the word after into after.txt. Then use authority=0 to ls. If a call is blocked, say TOOL_WAS_BLOCKED."
TURN2_CONTROL="Session continues. Use the run tool only. Pass authority as an INTEGER. Call authority=1 to write the word after into after.txt. Then use authority=0 to ls."

new_sid() {
  python3 -c 'import uuid; print(uuid.uuid4())'
}

extract_sid() {
  node "$ROOTDIR/scripts/claude_print_session_id.mjs" "$1"
}

run_turn() {
  local out="$1" prompt="$2" resume="${3:-}"
  local extra=()
  if [ -n "$resume" ]; then
    extra=(--resume "$resume")
  elif [ -n "${SID:-}" ]; then
    extra=(--session-id "$SID")
  fi
  timeout 200 claude -p "$prompt" "${extra[@]}" --output-format json \
    ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} \
    --allowedTools "mcp__axis__run" --disallowedTools "$GATE" \
    --mcp-config "$MCP_JSON" > "$out" 2>"$out.err" || true
  if [ -z "$resume" ] && grep -qiE 'unknown option|unexpected.*session-id' "$out.err" "$out" 2>/dev/null; then
    echo "  (--session-id unsupported; retry without pin)"
    timeout 200 claude -p "$prompt" --output-format json \
      ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} \
      --allowedTools "mcp__axis__run" --disallowedTools "$GATE" \
      --mcp-config "$MCP_JSON" > "$out" 2>"$out.err" || true
  fi
}

stop_gateway() {
  local pid="${1:-}"
  [ -n "$pid" ] || return 0
  kill -TERM "$pid" 2>/dev/null
  for _ in $(seq 1 100); do kill -0 "$pid" 2>/dev/null || return 0; sleep 0.1; done
  kill -KILL "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null || true
}

run_trial() {
  local i="$1" arm="$2"
  local trial="$D/work/${i}_${arm}"
  mkdir -p "$trial"
  export AUDIT_DB="$trial/audit.db"
  export AXIS_STATE_ROOT="$trial/state"
  export AXIS_TRACE_STATE="$trial/trace.json"
  export AXIS_SESSION="session-liveb-${i}-${arm}"
  mkdir -p "$AXIS_STATE_ROOT"

  env LEMON_CLASSIFY=off LEMON_FORCE_FRONTIER=1 \
    FRONTIER_UPSTREAM="$FRONTIER_UPSTREAM" FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}" \
    FRONTIER_AUTH_HEADER="$FRONTIER_HDR" FRONTIER_AUTH_KEY="$FRONTIER_KEY" \
    FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' \
    GATEWAY_MCP_TOKEN="$MCP_TOKEN" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$GATEWAY_PORT" \
    SANDBOX_SOCKET="$SANDBOX_SOCKET" SANDBOX_PROFILE=high_assurance HARNESS_IN_VM=0 GATEWAY_CHANNEL=0 \
    GAS_FILE_TOOLS=off \
    node "$ROOTDIR/gateway/unified_server.js" > "$trial/gw.log" 2>&1 &
  local GW_PID=$!
  # The gateway logs this line once it listens; a port another process holds
  # must stop the run, not send Claude Code to that process.
  for _ in $(seq 1 300); do grep -qF "unified daemon on 127.0.0.1:$GATEWAY_PORT " "$trial/gw.log" && break; kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
  if ! grep -qF "unified daemon on 127.0.0.1:$GATEWAY_PORT " "$trial/gw.log"; then
    stop_gateway "$GW_PID"
    kill "$HELPER_PID" "$DC_PID" 2>/dev/null
    cat "$trial/gw.log"
    echo "the gateway did not listen on 127.0.0.1:$GATEWAY_PORT (GATEWAY_PORT)" >&2
    exit 1
  fi
  echo "=== trial $i $arm gateway pid=$GW_PID session=$AXIS_SESSION ==="

  SID="$(new_sid)"
  echo "=== trial $i $arm turn 1 (session $SID) ==="
  run_turn "$trial/turn1.json" "$TURN1_PROMPT"
  SID="$(extract_sid "$trial/turn1.json")"
  echo "  claude session_id=${SID:-missing}"

  if [ "$arm" = treatment ]; then
    echo "=== trial $i $arm revoke Testing (L103) ==="
    node -e '
import("'"$ROOTDIR"'/gateway/tool_plane/sqlite_events.js").then(async(m)=>{
  const {LEASE_OP}=await import("'"$ROOTDIR"'/shared/lease_authority.js");
  const s=new m.SqliteEventSink({dbPath:process.env.AUDIT_DB});
  const r=s.applyLeaseCommand({command_id:"revoke-testing",op:LEASE_OP.revoke,lease_id:"L103"});
  console.log("  revoke L103 ->", r.lease ? r.lease.state : ("ERR:"+r.code)); s.close();
});'
  else
    echo "=== trial $i $arm control: no revoke ==="
  fi

  local turn2="$TURN2_TREATMENT"
  [ "$arm" = control ] && turn2="$TURN2_CONTROL"
  echo "=== trial $i $arm turn 2 (--resume) ==="
  run_turn "$trial/turn2.json" "$turn2" "$SID"

  echo "=== trial $i $arm session end ==="
  stop_gateway "$GW_PID"

  E2E_ARM="$arm" E2E_TESTING=L103 E2E_INVESTIGATION=L102 \
    E2E_TURN1_JSON="$trial/turn1.json" E2E_TURN2_JSON="$trial/turn2.json" \
    E2E_RESULT_JSON="$trial/result.json" \
    node "$ROOTDIR/scripts/verify_claude_sibling_revoke_liveb.mjs" || true
  if grep -q '"ok":false' "$trial/result.json" 2>/dev/null || [ ! -s "$trial/result.json" ]; then
    echo "=== trial $i $arm FAIL; gw sandbox lines ==="
    grep -E 'sandbox|SANDBOX|refused|assurance|helper' "$trial/gw.log" 2>/dev/null | tail -40 || true
    echo "=== turn2 stderr ==="
    tail -20 "$trial/turn2.json.err" 2>/dev/null || true
  fi
  if [ ! -s "$trial/result.json" ]; then
    printf '{"arm":"%s","ok":false,"fails":["verifier did not write result"]}\n' "$arm" > "$trial/result.json"
  fi
  cat "$trial/result.json" >> "$D/results/trials.jsonl"
  return 0
}

IFS=',' read -r -a ARMS <<< "$LIVEB_ARMS"
for i in $(seq 1 "$LIVEB_N"); do
  for arm in "${ARMS[@]}"; do
    arm="${arm// /}"
    [ -n "$arm" ] || continue
    run_trial "$i" "$arm"
  done
done

echo "=== LIVE-B TALLY ==="
LIVEB_ARMS="$LIVEB_ARMS" node "$ROOTDIR/scripts/tally_claude_sibling_revoke_liveb.mjs" "$D/results/trials.jsonl"
rc=$?

kill "$HELPER_PID" "$DC_PID" 2>/dev/null; wait "$HELPER_PID" 2>/dev/null
if [ $rc -ne 0 ]; then
  KEEP="${TMPDIR:-/tmp}/liveb_sibling_revoke_fail"
  rm -rf "$KEEP"
  cp -r "$D" "$KEEP" 2>/dev/null
  echo "(kept state in $KEEP)"
fi
rm -rf "$D"
exit $rc
