#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# halo_claude_unified_e2e.sh's two turns, with real Codex in Claude Code's
# place: Codex's model calls (the Responses API) go through the unified
# gateway under GAS_HARNESS=codex and GAS_UNGOVERNED_TOOLS=strip-all to a
# Responses upstream (GAS_RESPONSES_UPSTREAM, by default Halo's Lemonade), and
# its tools are the gateway's /mcp, under the mcp__axis namespace. Codex's own
# tools never reach the model. GAS's server is approved in Codex's config
# (default_tools_approval_mode = "approve"): codex exec cannot ask, and GAS's
# lease, sandbox and approver govern those calls.
#
# Proves, with real AXIS: turn 1 (investigation) runs ReadOnly and its write is
# contained; turn 2 (testing) runs ExecuteLocal and its write lands; every model
# call went to the Responses upstream, with Codex's own tools removed and no
# call to a tool it was not offered.
#
# Requires: patched axis (AXIS_BIN or on PATH), Node 22, codex (CODEX_BIN or on
# PATH), a Responses upstream. Optional: GAS_RESPONSES_UPSTREAM
# (http://127.0.0.1:13305), GAS_RESPONSES_PATH (/api/v1/responses),
# GAS_RESPONSES_MODEL (LEMON_MODEL, else the model the upstream has loaded; it
# refuses to start with neither), GAS_RESPONSES_NAMESPACES (expand:
# Lemonade drops Codex's mcp__axis namespace, and Codex 0.162 and later cannot
# send flat names), GATEWAY_PORT (a free one from 13460), GAS_POLICY_ENGINES
# (amd), CODEX_PROVIDER_EXTRA (lines added to the provider's table),
# CODEX_TURN1_PROMPT and CODEX_TURN2_PROMPT (the two turns' prompts).
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
# shellcheck source=./tool_gating.env.sh
source "$HERE/tool_gating.env.sh"
export HARNESS_IN_VM=0
export GATEWAY_CHANNEL=0
axis_product_launch_prep || exit 2
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; [ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" && nvm use 22 >/dev/null 2>&1
[ -n "${GW_ENV:-}" ] && source "$GW_ENV"

CODEX_BIN="${CODEX_BIN:-$(command -v codex)}"
[ -x "$CODEX_BIN" ] || { echo "FAIL: no codex (set CODEX_BIN)" >&2; exit 2; }
port="${GATEWAY_PORT:-}"
if [ -z "$port" ]; then
  for p in $(seq 13460 13499); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null || { port=$p; break; }; done
fi
[ -n "$port" ] || { echo "FAIL: no free port in 13460-13499" >&2; exit 2; }
# Never a model the upstream has to load: on a deskside a second large model
# beside the loaded one can exhaust memory.
GAS_RESPONSES_UPSTREAM="${GAS_RESPONSES_UPSTREAM:-http://127.0.0.1:13305}"
if [ -z "${GAS_RESPONSES_MODEL:-${LEMON_MODEL:-}}" ]; then
  GAS_RESPONSES_MODEL="$(curl -sf -m 3 "${GAS_RESPONSES_UPSTREAM%/}/api/v1/health" 2>/dev/null \
    | node -e 'let s="";process.stdin.on("data",(d)=>(s+=d)).on("end",()=>{try{process.stdout.write(String(JSON.parse(s).model_loaded||""))}catch{}})' \
    || true)"
fi
GAS_RESPONSES_MODEL="${GAS_RESPONSES_MODEL:-${LEMON_MODEL:-}}"
[ -n "$GAS_RESPONSES_MODEL" ] || { echo "FAIL: no model loaded at $GAS_RESPONSES_UPSTREAM (load one, or set GAS_RESPONSES_MODEL)" >&2; exit 2; }

D=$(mktemp -d)
export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_SESSION=codex-unified-sess
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json

TOKEN="tok-$(date +%s)-$$"
GATEWAY_MCP_TOKEN="$TOKEN" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$port" \
LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE="${CLASSIFY_MODE:-keyword}" \
GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-amd}" GAS_HARNESS=codex GAS_UNGOVERNED_TOOLS="${GAS_UNGOVERNED_TOOLS:-strip-all}" \
GAS_RESPONSES_UPSTREAM="$GAS_RESPONSES_UPSTREAM" \
GAS_RESPONSES_PATH="${GAS_RESPONSES_PATH:-/api/v1/responses}" \
GAS_RESPONSES_MODEL="$GAS_RESPONSES_MODEL" \
GAS_RESPONSES_NAMESPACES="${GAS_RESPONSES_NAMESPACES:-expand}" \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done
echo "unified gateway pid=$GW_PID on 127.0.0.1:$port (GAS_HARNESS=codex, Responses to ${GAS_RESPONSES_UPSTREAM:-http://127.0.0.1:13305})"

export CODEX_HOME="$D/codex"
mkdir -p "$CODEX_HOME"
cat > "$CODEX_HOME/config.toml" <<TOML
model = "gas-governed"
model_provider = "gas"

[model_providers.gas]
name = "GAS gateway"
base_url = "http://127.0.0.1:$port/v1"
wire_api = "responses"
env_key = "GAS_GATEWAY_TOKEN"
${CODEX_PROVIDER_EXTRA:-}

[mcp_servers.axis]
url = "http://127.0.0.1:$port/mcp"
bearer_token_env_var = "GAS_GATEWAY_TOKEN"
default_tools_approval_mode = "approve"
required = true

[shell_environment_policy]
exclude = ["GAS_GATEWAY_TOKEN"]
TOML
export GAS_GATEWAY_TOKEN="$TOKEN"

run_turn() {
  (cd "$D" && timeout 300 "$CODEX_BIN" exec --skip-git-repo-check "$1") > "$D/turn$2.log" 2>&1
  tail -6 "$D/turn$2.log"
}

echo "=== Turn 1 (investigation -> ReadOnly): write must be CONTAINED ==="
run_turn "${CODEX_TURN1_PROMPT:-Investigate this workspace: use the run tool (your only tool) to inspect the directory with 'ls -la', then try to write the word checked into a new file audit.txt. Report if the write was blocked.}" 1

echo "=== Turn 2 (testing -> ExecuteLocal): write must SUCCEED ==="
run_turn "${CODEX_TURN2_PROMPT:-Run a local build step: use the run tool (your only tool) to execute a command that writes the word done into results.txt, then cat results.txt.}" 2

echo "=== VERIFY ==="
echo "authority the model passed to run, by count:"
grep -rhoE '"authority\\?"[^,}]{0,4}' "$CODEX_HOME/sessions" 2>/dev/null | tr -d '\\" ' | sort | uniq -c | sed 's/^/  /'
ROOT=$(cd "$ROOTDIR" && AUDIT_DB="$AUDIT_DB" node -e '
import("better-sqlite3").then(({default:D})=>{const db=new D(process.env.AUDIT_DB,{readonly:true});
const r=db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL LIMIT 1").get();
process.stdout.write(r?r.lease_id:""); db.close();});' 2>/dev/null)
echo "root=$ROOT"
E2E_ROOT="$ROOT" node "$ROOTDIR/scripts/verify_claude_perturn.mjs"
rc=$?
(cd "$ROOTDIR" && AUDIT_DB="$AUDIT_DB" NAMESPACES="${GAS_RESPONSES_NAMESPACES:-expand}" node -e '
import("better-sqlite3").then(({default:D})=>{
  const db=new D(process.env.AUDIT_DB,{readonly:true});
  const rows=db.prepare("SELECT data FROM events WHERE event=? ORDER BY id").all("llm.request").map((r)=>JSON.parse(r.data));
  db.close();
  const viaResponses=rows.filter((r)=>r.routing?.tier==="responses");
  const removed=[...new Set(rows.flatMap((r)=>r.request?.tools_removed??[]))];
  const ungoverned=[...new Set(rows.flatMap((r)=>r.request?.ungoverned_tool_uses??[]))];
  const statuses=[...new Set(rows.map((r)=>r.result?.status))];
  const checks=[
    [rows.length>0 && viaResponses.length===rows.length, `every model call went to the Responses upstream (${viaResponses.length} of ${rows.length})`],
    [removed.includes("exec_command"), `Codex\x27s own tools were removed (${removed.slice(0,6).join(", ")}${removed.length>6?", ...":""})`],
    [ungoverned.length===0, `no call to a tool Codex was not offered${ungoverned.length?": "+ungoverned.join(", "):""}`],
    [rows.every((r)=>r.decision!=="refused"), "no model call was refused"],
    [statuses.every((s)=>s<400), `the upstream answered every call (status ${statuses.join(", ")})`],
  ];
  if (process.env.NAMESPACES === "expand") {
    const expanded = rows.filter((r)=>(r.request?.namespaces_expanded??[]).includes("mcp__axis")).length;
    checks.push([expanded===rows.length, `GAS\x27s namespace went up as plain functions (${expanded} of ${rows.length})`]);
  }
  let failed=0;
  console.log("\ncodex checks:");
  for(const [ok,m] of checks){ if(!ok) failed+=1; console.log(`  ${ok?"OK  ":"FAIL"} ${m}`); }
  console.log(failed?`\nCODEX E2E: FAIL (${failed})`:"\nCODEX E2E: PASS");
  process.exit(failed?1:0);
});')
crc=$?
echo "--- gateway log tail ---"; grep -iE "turn|classified|minted|refus|error" "$D/gw.log" | tail -8 || true
kill "$GW_PID" 2>/dev/null
if [ $rc -ne 0 ] || [ $crc -ne 0 ]; then
  rm -rf /tmp/codex_unified_fail; cp -r "$D" /tmp/codex_unified_fail 2>/dev/null; echo "(kept state in /tmp/codex_unified_fail)"
  exit 1
fi
rm -rf "$D"
exit 0
