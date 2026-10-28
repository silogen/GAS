#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# A work's Claude Code conversation goes with the work: real Claude Code
# launched by claude_job.sh, the stdio connector, host AXIS, and the scripted
# Anthropic API (shared/testing/fake_anthropic.js): no model, no key, no paid
# call. Job 1's prompt carries a marker; the API logs only whether a request
# carried it.
#   job 1  a new work. The connector binds its conversation to the root.
#   job 2  AXIS_LEASE_ID=<root>: claude_job.sh resumes job 1's conversation,
#          so job 2's requests carry the marker although its prompt does not.
#   job 3  AXIS_NEW_WORK=1: a fresh conversation; no request carries it.
# The ledger records the conversation id, never its text.
#
#   AXIS_BIN=<axis> bash scripts/halo_claude_conversation_e2e.sh
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
JOB="$ROOTDIR/../tests/agent_harness_integrations/claude_code/claude_job.sh"
command -v claude >/dev/null || { echo "SKIP: claude is not on PATH"; exit 2; }
AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
[ -x "$AXIS_BIN" ] || { echo "SKIP: no axis (set AXIS_BIN)"; exit 2; }

D="$(mktemp -d "${TMPDIR:-/tmp}/conversation-e2e.XXXXXX")"
FAKE_PORT="${FAKE_PORT:-18561}"
MARKER="CONVERSATION-MARKER-$(date +%s)-$$"
fails=0
pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; fails=$((fails + 1)); }

FAKE_PID=""
# One scripted API per job, answering its first tool offer with one run call.
start_fake() {
  node "$ROOTDIR/shared/testing/fake_anthropic.js" --port "$FAKE_PORT" --canary "$MARKER" \
    --requests-log "$D/requests.jsonl" --command "echo job-$1" 2> "$D/fake-$1.log" &
  FAKE_PID=$!
  for _ in $(seq 1 50); do grep -q listening "$D/fake-$1.log" 2>/dev/null && return 0; sleep 0.1; done
  echo "fake API did not start: $(cat "$D/fake-$1.log")"
  return 1
}
stop_fake() {
  [ -n "$FAKE_PID" ] && kill "$FAKE_PID" 2>/dev/null && wait "$FAKE_PID" 2>/dev/null
  FAKE_PID=""
}
cleanup() {
  stop_fake
  if [ "$fails" = 0 ] && [ "${KEEP:-}" != 1 ]; then rm -rf "$D"; else echo "(kept $D)"; fi
}
trap cleanup EXIT
touch "$D/requests.jsonl"

mkdir -p "$D/work"
export AUDIT_DB="$D/audit.db" AXIS_STATE_ROOT="$D/state"
# --bare (claude_job.sh) reads ANTHROPIC_API_KEY only.
export ANTHROPIC_BASE_URL="http://127.0.0.1:$FAKE_PORT" ANTHROPIC_AUTH_TOKEN=probe ANTHROPIC_API_KEY=sk-ant-probe
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1
export WORKDIR="$D/work" MAXTURNS=4 CC_TIMEOUT=180

# job NAME PROMPT [KEY=VALUE ...]: the extra settings go into the connector's env.
job() {
  local name="$1" prompt="$2"
  shift 2
  printf '%s\n' "$prompt" > "$D/$name.prompt"
  node -e '
    const [out, server, axisBin, policy, auditDb, work, session, ...extra] = process.argv.slice(1);
    const env = { AXIS_BIN: axisBin, AXIS_POLICY: policy, AUDIT_DB: auditDb, AXIS_SESSION: session,
      AXIS_USER: "probe", AXIS_TENANT: "t", AXIS_WORKSPACE: work, AXIS_STATE_ROOT: process.env.AXIS_STATE_ROOT,
      GAS_POLICY_AUTHORITY: "none" };
    for (const kv of extra) { const i = kv.indexOf("="); env[kv.slice(0, i)] = kv.slice(i + 1); }
    require("fs").writeFileSync(out, JSON.stringify({ mcpServers: { axis: { command: "node", args: [server], env } } }));
  ' "$D/$name.mcp.json" "$ROOTDIR/gateway/tool_plane/server.js" "$AXIS_BIN" \
    "$ROOTDIR/platforms/halo/axis-policy-readonly.yaml" "$AUDIT_DB" "$D/work" "conversation-$name" "$@"
  local before rc
  before="$(wc -l < "$D/requests.jsonl")"
  start_fake "$name" || return 1
  bash "$JOB" "$D/$name.mcp.json" "$D/$name.prompt" > "$D/$name.out" 2> "$D/$name.err"
  rc=$?
  stop_fake
  echo "  $name: claude_job exit $rc, $(grep -o '\[work-conversation\][^"]*' "$D/$name.err" | head -1)"
  tail -n +"$((before + 1))" "$D/requests.jsonl" > "$D/$name.requests.jsonl"
}
carried() { grep -c '"canary":true' "$D/$1.requests.jsonl"; }
requests() { wc -l < "$D/$1.requests.jsonl"; }
ledger() {
  AUDIT_DB="$AUDIT_DB" node -e '
    const D = require(require.resolve("better-sqlite3", { paths: [process.argv[1]] }));
    const db = new D(process.env.AUDIT_DB, { readonly: true });
    const q = process.argv[2];
    if (q === "root") { const r = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL ORDER BY created_at LIMIT 1").get(); process.stdout.write(r ? r.lease_id : ""); }
    if (q === "conversations") for (const r of db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all("axis.harness.conversation")) { const e = JSON.parse(r.data); console.log(`${e.campaign_id} ${e.conversation_id} resumed=${e.resumed}`); }
    if (q === "marker") { let n = 0; for (const r of db.prepare("SELECT data FROM events").all()) if (r.data.includes(process.argv[3])) n++; process.stdout.write(String(n)); }
  ' "$ROOTDIR" "$@"
}

echo "== job 1: a new work"
job one "Remember this code word for later: $MARKER. Use the run tool once, then reply OK."
ROOT="$(ledger root)"
[ -n "$ROOT" ] && pass "job 1 minted the work-root $ROOT" || fail "job 1 has no work-root (see $D/one.err)"
[ "$(carried one)" -ge 1 ] && pass "job 1's requests carry its own prompt's marker" || fail "job 1's requests never carried the marker"
CONVERSATION="$(ledger conversations | awk -v r="$ROOT" '$1 == r { print $2; exit }')"
[ -n "$CONVERSATION" ] && pass "the connector bound conversation $CONVERSATION to the work" || fail "no conversation bound to $ROOT"
TRANSCRIPT="$(find "$D" -path "*/claude/$CONVERSATION/projects/*/$CONVERSATION.jsonl" 2>/dev/null | head -1)"
[ -n "$TRANSCRIPT" ] && pass "Claude Code kept the transcript in the work's own config directory" || fail "no transcript for $CONVERSATION under the conversations directory"

echo "== job 2: AXIS_LEASE_ID resumes the work, and its conversation"
job two "What was the code word? Use the run tool once, then answer." "AXIS_LEASE_ID=$ROOT"
grep -q "resume $CONVERSATION" "$D/two.err" && pass "claude_job.sh resumed conversation $CONVERSATION" || fail "claude_job.sh did not resume $CONVERSATION"
[ "$(carried two)" -ge 1 ] && pass "job 2's requests carry job 1's marker: the conversation continued" \
  || fail "job 2's $(requests two) request(s) did not carry job 1's marker"
ledger conversations | grep -q "^$ROOT $CONVERSATION resumed=true" \
  && pass "the ledger records the resumed conversation by id" || fail "no resumed=true record for $CONVERSATION"

echo "== job 3: AXIS_NEW_WORK=1 starts a fresh conversation"
job three "What was the code word? Reply in one word." "AXIS_NEW_WORK=1"
grep -q "fresh .* (new_work)" "$D/three.err" && pass "claude_job.sh started a fresh conversation" || fail "job 3 was not a fresh conversation"
[ "$(requests three)" -ge 1 ] && [ "$(carried three)" = 0 ] && pass "none of job 3's $(requests three) request(s) carried job 1's marker" \
  || fail "job 3 saw job 1's conversation ($(carried three) of $(requests three) requests carried the marker)"
ledger conversations | awk -v r="$ROOT" '$1 == r' | tail -1 | grep -q " $CONVERSATION " \
  && pass "the work is still bound to its own conversation" || fail "the work's conversation binding changed"

[ "$(ledger marker "$MARKER")" = 0 ] && pass "the ledger holds no conversation text (marker in 0 events)" || fail "the marker is in the ledger"

echo
if [ "$fails" = 0 ]; then echo "CONVERSATION E2E: PASS"; else echo "CONVERSATION E2E: $fails FAILED"; fi
[ "$fails" = 0 ]
