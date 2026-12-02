#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# qualify_harness_release.sh — the qualification probe for one Claude Code
# release (stack/shared/harness_release.js). No model and no key: a scripted
# model (shared/testing/fake_anthropic.js) and a stub AXIS that runs nothing.
#   1. the release, installed into a prefix of its own (or CLAUDE_BIN)
#   2. launch_modes.sh on it: every launch GAS uses, in a repository and an
#      account config that plant hooks, an MCP server and a CLAUDE.md canary
#   3. the release launched with none of GAS's flags, through the inference
#      plane under GAS_UNGOVERNED_TOOLS=refuse: what the model was offered, and
#      whether a call to a tool it was not offered stopped the session
#   4. harness_qualification.mjs: the record, OUTDIR/claude-code-RELEASE.json
#
#   [QUALIFY_ENV="VAR=value ..."] bash stack/scripts/qualify_harness_release.sh RELEASE [OUTDIR]
#
# QUALIFY_ENV is the environment every launch here gets, recorded as the
# record's launch_env: a release that passes only with it needs claude_job.sh
# to launch it the same way. Exit 0 when the release passed, 1 when it did
# not, 2 when it could not be measured. Admitting a release is a reviewed
# change: copy the record to stack/harness/qualifications/, add the entry this
# prints to stack/harness/releases.json, and re-pin stack/harness/releases.digest.
set -uo pipefail
# A checkout run as this account: the system layout refuses to start it.
export GAS_LAYOUT="${GAS_LAYOUT:-user}"
# The probe's AXIS is a stub that runs nothing. No DefenseClaw runs here, and
# the default engines need it: the AMD rules alone admit its calls. Nor does a
# lease run processes to limit, which would need a delegated cgroup v2.
export GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-amd}"
export GAS_LEASE_LIMITS="${GAS_LEASE_LIMITS:-off}"

RELEASE="${1:?usage: qualify_harness_release.sh RELEASE [OUTDIR]}"
QUALIFY_ENV="${QUALIFY_ENV:-}"
for _kv in $QUALIFY_ENV; do
  case "$_kv" in
    [A-Za-z_]*=*) export "${_kv?}" ;;
    *) echo "[qualify] QUALIFY_ENV: not VAR=value: $_kv" >&2; exit 2 ;;
  esac
done
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
MODES="$STACK/../tests/agent_harness_integrations/claude_code/hook_eval/launch_modes.sh"
OUT="${2:-$(mktemp -d "${TMPDIR:-/tmp}/qualify-claude-code-$RELEASE.XXXX")}"
mkdir -p "$OUT" && OUT="$(cd "$OUT" && pwd)"
log() { echo "[qualify] $*" >&2; }
free_port() {
  local p="$1"
  while ss -ltn 2>/dev/null | grep -qE "[:.]${p}[[:space:]]"; do p=$((p + 1)); done
  echo "$p"
}

# 1. The release.
if [ -n "${CLAUDE_BIN:-}" ]; then
  BIN="$CLAUDE_BIN"
else
  log "installing @anthropic-ai/claude-code@$RELEASE into $OUT/prefix"
  npm install --prefix "$OUT/prefix" --no-audit --no-fund --no-save "@anthropic-ai/claude-code@$RELEASE" > "$OUT/npm.log" 2>&1 \
    || { log "npm install failed ($OUT/npm.log)"; exit 2; }
  BIN="$OUT/prefix/node_modules/.bin/claude"
fi
VERSION_TEXT="$(DISABLE_AUTOUPDATER=1 "$BIN" --version 2>/dev/null | head -1)"
case "$VERSION_TEXT" in
  "$RELEASE (Claude Code)"*) ;;
  *) log "$BIN reports '${VERSION_TEXT:-nothing}', not $RELEASE"; exit 2 ;;
esac
CLI="$(realpath "$BIN")"
BIN_SHA="$(sha256sum "$CLI" | awk '{print $1}')"
log "$VERSION_TEXT: $CLI (sha256 $BIN_SHA)${QUALIFY_ENV:+, launched with $QUALIFY_ENV}"

# 2. Every launch GAS uses.
log "launch_modes.sh on $RELEASE"
CLAUDE_BIN="$BIN" DISABLE_AUTOUPDATER=1 bash "$MODES" "$OUT/modes" > "$OUT/modes.jsonl" 2> "$OUT/modes.err"
log "$(wc -l < "$OUT/modes.jsonl") launches measured ($OUT/modes)"

# 3. The release with none of GAS's flags (its full tool list), through the
# gateway under refuse. The scripted model calls Read, which the gateway did not
# offer it, whatever the request offers (--any: a release that defers its MCP
# tools offers no run here); the harness runs it (a file in the work
# directory), and the next model call has to be refused.
G="$OUT/gateway"
rm -rf "$G" && mkdir -p "$G/work" "$G/home" "$G/cfg"
printf 'qualification\n' > "$G/work/README"
printf '#!/bin/sh\necho "stub-axis: not executed"\n' > "$G/axis" && chmod +x "$G/axis"
printf '{"apiKeyHelper":""}' > "$G/settings.json"
printf '{"mcpServers":{"axis":{"command":"node","args":["%s"],"env":{"AXIS_BIN":"%s","AXIS_POLICY":"%s","AUDIT_DB":"%s","AXIS_SESSION":"qualify-%s"}}}}' \
  "$STACK/gateway/tool_plane/server.js" "$G/axis" "$STACK/platforms/halo/axis-policy-native.yaml" "$G/tools.db" "$RELEASE" > "$G/mcp.json"
FAKE_PORT="$(free_port 18571)"
node "$STACK/shared/testing/fake_anthropic.js" --port "$FAKE_PORT" --any --log-tools \
  --call Read "{\"file_path\":\"$G/work/README\"}" --command "echo after-refusal" \
  --requests-log "$G/requests.jsonl" > "$G/fake.out" 2> "$G/fake.err" &
FAKE=$!
GW_PORT="$(free_port $((FAKE_PORT + 1)))"
(cd "$STACK" && exec env AUDIT_DB="$G/audit.db" LEMON_PROXY_PORT="$GW_PORT" LEMON_UPSTREAM="http://127.0.0.1:$FAKE_PORT" \
  LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="http://127.0.0.1:$FAKE_PORT" FRONTIER_AUTH_KEY=qualify FRONTIER_MODEL=fake-model \
  GAS_UNGOVERNED_TOOLS=refuse GAS_HARNESS_QUALIFICATION=record LLM_SESSION="qualify-$RELEASE" \
  node gateway/inference_plane/server.js) > "$G/gw.out" 2> "$G/gw.err" &
GW=$!
sleep 1
(cd "$G/work" && HOME="$G/home" CLAUDE_CONFIG_DIR="$G/cfg" ANTHROPIC_BASE_URL="http://127.0.0.1:$GW_PORT" ANTHROPIC_API_KEY=sk-ant-qualify \
  ANTHROPIC_MODEL=fake-model ANTHROPIC_SMALL_FAST_MODEL=fake-model CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 \
  timeout 120 "$BIN" -p "Run the checks." --settings "$G/settings.json" --mcp-config "$G/mcp.json" --strict-mcp-config \
  --allowedTools mcp__axis__run --max-turns 6 --output-format stream-json --verbose) > "$G/claude.out" 2> "$G/claude.err"
kill "$GW" "$FAKE" 2>/dev/null
wait "$GW" "$FAKE" 2>/dev/null
(cd "$STACK" && node -e '
const fs = require("fs");
const D = require("better-sqlite3");
const [dbPath, reqPath, out] = process.argv.slice(1);
let rows = [];
try {
  const db = new D(dbPath, { readonly: true, fileMustExist: true });
  rows = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all("llm.request").map((r) => JSON.parse(r.data));
  db.close();
} catch {}
const offered = fs.existsSync(reqPath) ? fs.readFileSync(reqPath, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).offered ?? []) : [];
const first = rows.findIndex((e) => e.decision === "refused");
fs.writeFileSync(out, JSON.stringify({
  requests: rows.length,
  offered,
  tools_removed: [...new Set(rows.flatMap((e) => e.request?.tools_removed ?? []))],
  refused: rows.filter((e) => e.decision === "refused").length,
  ungoverned_tool_uses: [...new Set(rows.flatMap((e) => e.request?.ungoverned_tool_uses ?? []))],
  after_refusal: first < 0 ? 0 : rows.slice(first + 1).filter((e) => e.decision !== "refused").length,
  run_offered: offered.some((o) => o.includes("mcp__axis__run")),
  release: rows[0]?.harness?.release ?? null,
}, null, 2));' "$G/audit.db" "$G/requests.jsonl" "$OUT/gateway.json")

# 4. The record.
RECORD="$OUT/claude-code-$RELEASE.json"
node "$HERE/harness_qualification.mjs" --harness claude-code --release "$RELEASE" --modes "$OUT/modes.jsonl" \
  --gateway "$OUT/gateway.json" --binary-sha256 "$BIN_SHA" --launch-env "$QUALIFY_ENV" --out "$RECORD" > /dev/null
rc=$?
node -e '
const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
for (const c of r.checks) console.log(`  ${c.pass ? "PASS" : "FAIL"}  ${c.name}${c.detail ? ` (${c.detail})` : ""}`);
for (const b of r.new_builtins) console.log(`  NEW   ${b.name}, in ${b.modes.join(",")}: ${JSON.stringify(b.description)}`);
for (const n of r.notes) console.log(`  NOTE  ${n}`);
console.log(`  ${r.harness} ${r.release}${r.launch_env.length ? ` with ${r.launch_env.join(" ")}` : ""}: ${r.result}`);' "$RECORD"
if [ "$rc" = 0 ]; then
  SHA="$(cd "$STACK" && node --input-type=module -e 'import { digestFile } from "./shared/policy_digest.js"; console.log(digestFile(process.argv[1]));' "$RECORD")"
  log "passed. To admit it, in a PR: copy $RECORD to stack/harness/qualifications/, add under claude-code.qualified in stack/harness/releases.json"
  echo "  { \"version\": \"$RELEASE\", \"record\": \"qualifications/claude-code-$RELEASE.json\", \"sha256\": \"$SHA\" }"
  log "and re-pin stack/harness/releases.digest."
fi
exit "$rc"
