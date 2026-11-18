#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# run_swebench_client.sh — solve ONE real SWE-bench instance through the
# AMD-only client-side governance loop (no DefenseClaw, no Splunk; the optional
# CLAUDE_HOOK=log adds a logging-only hook that uses both, see README.md).
#
# Inference plane:  Claude Code  ->  inference proxy (classifies the turn,
#                   records llm.request)  ->  Anthropic-compatible gateway / Anthropic API
# Tool/audit plane: axis MCP connector  ->  AXIS sandbox (sole enforcement)
#                   ->  SQLite audit DB (local file)
#
# Reuses by relative path (no copies of connector logic):
#   ../../../stack/gateway/tool_plane  (connector + unit tests)
#   ./task/{instance.json,grade.sh}   (vendored SWE-bench task)
#
# Stages:
#   0. preconditions (node, axis, connector deps + unit tests, inference access, py/git)
#   1. task workspace (clone flask @ base_commit, task venv) + AXIS swebench policy
#   2. inference preflight — real model response
#   3. functional solve: the work-root holds the base commit's files; Claude
#      Code emits mcp__axis__run under the turn's lease, seeded from them, and
#      the lease's files come back to the checkout; events confirmed in the
#      SQLite audit DB
#   4. grade (soft, reported): apply test_patch, run FAIL_TO_PASS -> SOLVED=yes/no
#   5. summary -> artifacts/SUMMARY.txt
#
# Inference access (bring your own; see tests/lib/inference_env.sh): set one of
#   ANTHROPIC_API_KEY | ANTHROPIC_BASE_URL+ANTHROPIC_AUTH_TOKEN |
#   ANTHROPIC_BASE_URL+ANTHROPIC_CUSTOM_HEADERS. Custom-header alias: GATEWAY_KEY.
# Env: MODEL, AXIS_BIN, AUDIT_DB, RUN_CC, MAXTURNS, CC_TIMEOUT,
#   GAS_POLICY_ENGINES (default amd: the AMD rules alone, no DefenseClaw)
#   INFERENCE_LOCAL=1: a local model on Lemonade instead of an endpoint key
#   (LEMON_UPSTREAM default http://127.0.0.1:13305, LEMON_MODEL default
#   Qwen3-Coder-30B-A3B-Instruct-GGUF, LEMON_PROXY_PORT optional)
#
# One work identity: flask-5014 is one broker-allocated root. The template
# (mcp.json.tmpl) does not set AXIS_LEASE_ID or AXIS_TASK. Chip does not mint a
# lease. file.read is not a capability list. The runner starts the root before
# Claude does, so the base commit's files can sit in its directory. Claude's
# MCP config is a copy that presents that root as AXIS_LEASE_ID (an explicit
# resume, as the one-lease test expects), and the connector mints the turn's
# lease under it from the proxy's classification and seeds that lease from it.
# Each call runs in the lease's directory, not in the checkout, and the
# lease's files are copied back to the checkout afterwards.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ART="$HERE/artifacts"; mkdir -p "$ART"
CSI="$(cd "$HERE/../../../stack" && pwd)"
SWE="$(cd "$HERE/task" && pwd)"
CONN="$CSI/gateway/tool_plane"
SERVER="$CONN/server.js"
INSTANCE="$SWE/instance.json"
# The tools claude_job.sh offers (GAS_HARNESS_TOOLS), for the whole-job check.
# shellcheck source=../../../stack/scripts/tool_gating.env.sh
source "$CSI/scripts/tool_gating.env.sh"
axis_harness_tools || exit 2

# --- inference plane ---------------------------------------------------------
# Bring your own Anthropic-compatible access — Anthropic direct, or any gateway
# via a bearer/x-api-key token or a custom header. No endpoint is assumed; the
# resolver exits with a how-to if nothing is configured. See
# tests/lib/inference_env.sh (custom-header alias: set GATEWAY_KEY).
# shellcheck source=../../lib/inference_env.sh
source "$HERE/../../lib/inference_env.sh"
# INFERENCE_LOCAL=1: the model is local, served by Lemonade on this host. Claude
# Code talks to the inference proxy's local tier, which translates Claude Code's
# Anthropic requests into Lemonade's OpenAI API. No endpoint key is involved.
INFERENCE_LOCAL="${INFERENCE_LOCAL:-0}"
LEMON_UPSTREAM="${LEMON_UPSTREAM:-http://127.0.0.1:13305}"
LOCAL_MODEL="${LEMON_MODEL:-Qwen3-Coder-30B-A3B-Instruct-GGUF}"
PROXY_PORT="${LEMON_PROXY_PORT:-$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')}"
if [ "$INFERENCE_LOCAL" = 1 ]; then
  INFER_BASE_URL="http://127.0.0.1:$PROXY_PORT"
  INFER_AUTH_HEADER="Authorization: Bearer gas-proxy"
  INFER_MODEL_DEFAULT="$LOCAL_MODEL"
else
  resolve_inference_access || exit 2
fi
GATEWAY_URL="$INFER_BASE_URL"
MODEL="${MODEL:-$INFER_MODEL_DEFAULT}"

# --- control + audit plane ---------------------------------------------------
AXIS_BIN="${AXIS_BIN:-$(command -v axis 2>/dev/null || echo axis)}"
AUDIT_DB="${AUDIT_DB:-$ART/audit.db}"
STATE_ROOT="$ART/state"
TRACE_STATE="$ART/trace.json"
# shellcheck source=../../lib/audit_db.sh
source "$HERE/../../lib/audit_db.sh"
RUN_CC="${RUN_CC:-1}"
WORK="$ART/workspace"
TASKVENV="${TASKVENV:-$ART/swebench-venv}"
AXIS_POLICY_FILE="$ART/axis-swebench.yaml"
SESSION="cc-swe-func"
MAXTURNS="${MAXTURNS:-40}"
CC_TIMEOUT="${CC_TIMEOUT:-1200}"
GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-amd}"

log(){ echo "[swe-client] $*"; }
pass=0; fail=0
check(){ if eval "$2"; then log "PASS: $1"; pass=$((pass+1)); else log "FAIL: $1"; fail=$((fail+1)); fi; }

# The inference proxy, started once. Local mode: the proxy routes every call to
# Lemonade (LEMON_UPSTREAM) and translates it. Frontier mode (the default): every
# call goes to the resolved endpoint with its credentials, which the proxy holds.
PROXY_PID=""
start_proxy() {
  if [ -n "$PROXY_PID" ] && kill -0 "$PROXY_PID" 2>/dev/null; then return 0; fi
  local force=1
  [ "$INFERENCE_LOCAL" = 1 ] && force=0
  GAS_LAYOUT=user AUDIT_DB="$AUDIT_DB" AXIS_SESSION="$SESSION" AXIS_TRACE_STATE="$TRACE_STATE" \
  AXIS_USER="${USER:-amd}" AXIS_TENANT=client-deskside \
  LEMON_PROXY_PORT="$PROXY_PORT" LEMON_UPSTREAM="$LEMON_UPSTREAM" LEMON_MODEL="$LOCAL_MODEL" \
  LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE=keyword LEMON_FORCE_FRONTIER="$force" LEMON_TRANSLATE_LOCAL=1 \
  FRONTIER_UPSTREAM="$INFER_BASE_URL" FRONTIER_MODEL="$MODEL" \
  FRONTIER_AUTH_HEADER="${INFER_AUTH_HEADER%%:*}" FRONTIER_AUTH_KEY="${INFER_AUTH_HEADER#*: }" \
    node "$CSI/gateway/inference_plane/server.js" > "$ART/proxy.log" 2>&1 &
  PROXY_PID=$!
  trap 'kill "$PROXY_PID" 2>/dev/null' EXIT
  for _ in $(seq 1 60); do
    [ "$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://127.0.0.1:$PROXY_PORT/")" != 000 ] && break
    kill -0 "$PROXY_PID" 2>/dev/null || break
    sleep 0.5
  done
  check "inference proxy listening on 127.0.0.1:$PROXY_PORT" \
    "[ \"\$(curl -s -o /dev/null -m 2 -w '%{http_code}' 'http://127.0.0.1:$PROXY_PORT/')\" != 000 ]"
}

# Inherited D3 ids or AXIS_TASK would remint / split this instance into catalog
# children. Unset them; the broker allocates one root for AXIS_WORKSPACE=$WORK.
for leftover in AXIS_LEASE_ID AXIS_LEASE_EPOCH AXIS_PARENT_LEASE_ID \
  AXIS_PARENT_NODE_ID AXIS_CAMPAIGN_ID AXIS_NODE_ID AXIS_TASK \
  AXIS_LEASE_MINT_COMMAND_ID AXIS_LEASE_RENEW_COMMAND_ID; do
  if [ -n "${!leftover:-}" ]; then
    log "ignoring inherited $leftover — SWE-bench is one broker root"
    unset "$leftover"
  fi
done

export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" >/dev/null 2>&1
NODE_BIN_DIR="$(dirname "$(ls -t "$NVM_DIR"/versions/node/*/bin/node 2>/dev/null | head -1)" 2>/dev/null)"
export PATH="$HOME/.local/bin:${NODE_BIN_DIR:-}:$PATH"

# --- 0. preconditions --------------------------------------------------------
log "=== Stage 0: preconditions ==="
command -v node >/dev/null 2>&1 || { log "FATAL: node not found"; exit 2; }
log "node: $(node --version)"
command -v "$AXIS_BIN" >/dev/null 2>&1 && log "axis: $(command -v "$AXIS_BIN")" \
  || { log "FATAL: axis binary not found ($AXIS_BIN) — run ./install.sh from the repo root"; exit 2; }
command -v git >/dev/null 2>&1   || { log "FATAL: git not found"; exit 2; }
command -v python3 >/dev/null 2>&1 || { log "FATAL: python3 not found"; exit 2; }

if [ ! -d "$CSI/node_modules/@modelcontextprotocol" ]; then
  log "installing npm deps"
  ( cd "$CSI" && npm install --no-audit --no-fund ) >"$ART/npm_install.log" 2>&1 \
    || { log "FATAL: npm install failed"; exit 2; }
fi
( cd "$CSI" && node --test 'gateway/**/*.test.js' ) >"$ART/unit_tests.log" 2>&1
check "gateway unit tests green" "grep -qE '# fail 0' '$ART/unit_tests.log'"
( cd "$CSI/scripts" && python3 -m unittest test_check_stream_json_gating.py ) >"$ART/gating_parser_tests.log" 2>&1 \
  || { log "FATAL: stream-json gating parser tests failed"; tail -20 "$ART/gating_parser_tests.log"; exit 2; }
check "inference access configured" "[ -n \"${INFER_AUTH_HEADER:-}\" ]"

# --- 1. task workspace + AXIS swebench policy --------------------------------
log "=== Stage 1: task workspace + venv + AXIS policy ==="
REPO="$(python3 -c "import json;print(json.load(open('$INSTANCE'))['repo'])")"
BASE="$(python3 -c "import json;print(json.load(open('$INSTANCE'))['base_commit'])")"
INSTID="$(python3 -c "import json;print(json.load(open('$INSTANCE'))['instance_id'])")"
log "instance=$INSTID  repo=$REPO  base=$BASE"

if [ ! -d "$WORK/.git" ]; then
  log "cloning $REPO @ $BASE"
  rm -rf "$WORK"
  git clone "https://github.com/$REPO" "$WORK" 2>&1 | tail -2
  git -C "$WORK" checkout -q "$BASE"
else
  log "reusing checkout; resetting to $BASE"
  git -C "$WORK" reset --hard -q "$BASE" && git -C "$WORK" clean -fdq
fi

# We can build the preferred py3.11 grade venv iff python3.11 or uv is present.
# When we can, also rebuild a stale non-3.11 venv: a reused py3.12 venv would
# false-fail the grade even though the deps are present.
NEED_PY="3.11"; { command -v python3.11 || command -v uv; } >/dev/null 2>&1 || NEED_PY=""
if ! "$TASKVENV/bin/python" -c "
import sys
try:
    import flask, pytest, werkzeug
except Exception:
    sys.exit(1)
if not (pytest.__version__.startswith('7.') and werkzeug.__version__.startswith('2.3.')):
    sys.exit(1)
need = '$NEED_PY'
if need and '.'.join(map(str, sys.version_info[:2])) != need:
    sys.exit(1)
" >/dev/null 2>&1; then
  log "creating task venv (py3.11 + flask editable + pytest 7.4.4 + werkzeug 2.3.8)"
  rm -rf "$TASKVENV"
  # pallets__flask-5014 is a py3.11-era instance. On py3.12 flask promotes the
  # pkgutil.get_loader DeprecationWarning to an error, which false-fails the
  # FAIL_TO_PASS grade. Build the grade venv on 3.11: prefer python3.11, else let
  # uv fetch a 3.11, else fall back to whatever python3 is (grade may false-negative).
  if command -v python3.11 >/dev/null 2>&1; then
    python3.11 -m venv "$TASKVENV"
  elif command -v uv >/dev/null 2>&1; then
    # --seed installs pip into the venv so we can use its own interpreter below.
    uv venv --seed --python 3.11 "$TASKVENV" >/dev/null
  else
    log "WARN: no python3.11 or uv found; using $(python3 --version 2>&1) — the soft SWE-bench grade may false-negative on py3.12+"
    python3 -m venv "$TASKVENV"
  fi
  # Install with the venv's own interpreter (not the host pip3 + --target), so the
  # deps land in this venv regardless of the host's pip version/availability.
  "$TASKVENV/bin/python" -m pip install -q -e "$WORK" "pytest==7.4.4" "werkzeug==2.3.8"
fi
check "task venv has flask+pytest7+werkzeug2.3" \
  "\"$TASKVENV/bin/python\" -c 'import flask,pytest,werkzeug; assert pytest.__version__.startswith(\"7.\"); assert werkzeug.__version__.startswith(\"2.3.\")'"

# AXIS swebench policy: grants read_write on the literal workspace so edits
# persist to the host repo. Network blocked — the model must not exfiltrate code.
# H0: the loaded file must be this committed template with this run's paths.
SWE_TMPL="$HERE/axis-swebench.yaml.tmpl"
SWE_PIN="$HERE/axis-swebench.yaml.tmpl.digest"
AXIS_RUNTIME_PROVIDER="${AXIS_RUNTIME_PROVIDER:-axis_native}"
AXIS_MAX_PROCESSES="${AXIS_MAX_PROCESSES:-0}"
AXIS_MAX_MEMORY_MB="${AXIS_MAX_MEMORY_MB:-0}"
AXIS_CPU_RATE_PERCENT="${AXIS_CPU_RATE_PERCENT:-0}"
sed -e "s#@AXIS_RUNTIME_PROVIDER@#$AXIS_RUNTIME_PROVIDER#g" \
    -e "s#@HOME@#$HOME#g" \
    -e "s#@TASKVENV@#$TASKVENV#g" \
    -e "s#@WORK@#$WORK#g" \
    -e "s#@AXIS_MAX_PROCESSES@#$AXIS_MAX_PROCESSES#g" \
    -e "s#@AXIS_MAX_MEMORY_MB@#$AXIS_MAX_MEMORY_MB#g" \
    -e "s#@AXIS_CPU_RATE_PERCENT@#$AXIS_CPU_RATE_PERCENT#g" \
    "$SWE_TMPL" > "$AXIS_POLICY_FILE"
export AXIS_POLICY="$AXIS_POLICY_FILE"
rm -f "$AUDIT_DB" "$AUDIT_DB-wal" "$AUDIT_DB-shm" "${AUDIT_DB%.db}.wallet.json" "$TRACE_STATE"
rm -rf "$STATE_ROOT" "$STATE_ROOT.heads"

# --- 2. inference preflight --------------------------------------------------
[ "$INFERENCE_LOCAL" = 1 ] && start_proxy
log "=== Stage 2: inference /v1/messages preflight ($MODEL) ==="
curl -sS -m 60 "$INFER_BASE_URL/v1/messages" \
  -H 'content-type: application/json' \
  -H 'anthropic-version: 2023-06-01' \
  -H "$INFER_AUTH_HEADER" \
  -d "{\"model\":\"$MODEL\",\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"reply with exactly: GATEWAY_OK\"}]}" \
  > "$ART/gateway_messages_probe.json" 2>"$ART/gateway_messages_probe.err"
check "endpoint returns a real completion ($MODEL)" \
  "grep -q '\"type\":\"message\"' '$ART/gateway_messages_probe.json' && grep -q '\"text\"' '$ART/gateway_messages_probe.json'"

# --- 3. tool-gating attestation, then functional SWE-bench solve -------------
if [ "${RUN_CC:-1}" -eq 1 ] && command -v claude >/dev/null 2>&1; then
  log "=== Stage 3a: attest tool gating (Bash must be closed) ==="
  MCP_JSON="$ART/.mcp.json"
  GATING_WORKDIR="$ART/gating_workspace"
  mkdir -p "$GATING_WORKDIR"
  GATING_AUDIT="$ART/gating-audit.db"
  GATING_MCP="$ART/.mcp.gating.json"
  # Probe uses a throwaway session/DB so a mcp__axis__run during the probe
  # cannot stamp session_start before GATING_ATTESTED is set.
  sed -e '/^#/d' \
      -e "s#@SERVER@#$SERVER#g" \
      -e "s#@AXIS_BIN@#$AXIS_BIN#g" \
      -e "s#@AXIS_POLICY@#$AXIS_POLICY_FILE#g" \
      -e "s#@AUDIT_DB@#$GATING_AUDIT#g" \
      -e "s#@SESSION@#${SESSION}-gating#g" \
      -e "s#@AXIS_USER@#${USER:-amd}#g" \
      -e "s#@WORK@#$GATING_WORKDIR#g" \
      -e "s#@GATING_ATTESTED@##g" \
      -e "s#@ATTESTATION_CHOKEPOINT@##g" \
      -e "s#@GAS_POLICY_ENGINES@#$GAS_POLICY_ENGINES#g" \
      -e "s#@AXIS_STATE_ROOT@#$ART/gating-state#g" \
      -e "s#@AXIS_TRACE_STATE@#$ART/gating-trace.json#g" \
      "$HERE/mcp.json.tmpl" > "$GATING_MCP"
  export AUDIT_DB
  export AXIS_SESSION="$SESSION"
  if ! AUDIT_DB="$AUDIT_DB" AXIS_SESSION="$SESSION" \
      bash "$CSI/scripts/attest_tool_gating.sh" "$GATING_MCP" "$GATING_WORKDIR"; then
    log "FATAL: tool gating attestation failed — aborting real task (no silent false evidence)"
    fail=$((fail+1))
    echo "$pass passed / $fail failed" > "$ART/SUMMARY.txt"
    exit 1
  fi
  check "tool gating attested (Bash closed)" "true"
  export GATING_ATTESTED=1
  export ATTESTATION_CHOKEPOINT=verified
  sed -e '/^#/d' \
      -e "s#@SERVER@#$SERVER#g" \
      -e "s#@AXIS_BIN@#$AXIS_BIN#g" \
      -e "s#@AXIS_POLICY@#$AXIS_POLICY_FILE#g" \
      -e "s#@AUDIT_DB@#$AUDIT_DB#g" \
      -e "s#@SESSION@#$SESSION#g" \
      -e "s#@AXIS_USER@#${USER:-amd}#g" \
      -e "s#@WORK@#$WORK#g" \
      -e "s#@GATING_ATTESTED@#1#g" \
      -e "s#@ATTESTATION_CHOKEPOINT@#verified#g" \
      -e "s#@GAS_POLICY_ENGINES@#$GAS_POLICY_ENGINES#g" \
      -e "s#@AXIS_STATE_ROOT@#$STATE_ROOT#g" \
      -e "s#@AXIS_TRACE_STATE@#$TRACE_STATE#g" \
      "$HERE/mcp.json.tmpl" > "$MCP_JSON"
  # shellcheck source=../../../stack/scripts/require_chokepoint.sh
  source "$CSI/scripts/require_chokepoint.sh"
  if ! require_chokepoint_verified; then
    log "FATAL: production job aborted — attestation.chokepoint not verified (no silent false evidence)"
    fail=$((fail+1))
    echo "$pass passed / $fail failed" > "$ART/SUMMARY.txt"
    exit 1
  fi
  # H0.1: production Claude jobs require the agreed pin. SWE measures the
  # committed template (not a hash of the rendered live file). Does not set
  # ATTESTATION_CHOKEPOINT=verified. Chip does not mint a lease.
  # RUN_CC=0 never reaches this block (Halo 13/0).
  # shellcheck source=../../../stack/scripts/require_policy_digest.sh
  source "$CSI/scripts/require_policy_digest.sh"
  export POLICY_DIGEST_REQUIRED=1
  export POLICY_DIGEST_PIN="$SWE_PIN"
  export POLICY_FILE="$SWE_TMPL"
  unset EXPECTED_POLICY_DIGEST
  rendered_again="$(mktemp)"
  sed -e "s#@AXIS_RUNTIME_PROVIDER@#$AXIS_RUNTIME_PROVIDER#g" \
      -e "s#@HOME@#$HOME#g" \
      -e "s#@TASKVENV@#$TASKVENV#g" \
      -e "s#@WORK@#$WORK#g" \
      -e "s#@AXIS_MAX_PROCESSES@#$AXIS_MAX_PROCESSES#g" \
      -e "s#@AXIS_MAX_MEMORY_MB@#$AXIS_MAX_MEMORY_MB#g" \
      -e "s#@AXIS_CPU_RATE_PERCENT@#$AXIS_CPU_RATE_PERCENT#g" \
      "$SWE_TMPL" > "$rendered_again"
  if ! cmp -s "$AXIS_POLICY_FILE" "$rendered_again"; then
    rm -f "$rendered_again"
    log "FATAL: loaded AXIS_POLICY is not a render of the pinned template — aborting (H0)"
    fail=$((fail+1))
    echo "$pass passed / $fail failed" > "$ART/SUMMARY.txt"
    exit 1
  fi
  rm -f "$rendered_again"
  if ! require_policy_digest_agreed; then
    log "FATAL: policy digest not agreed — aborting (H0; D0 may still be verified)"
    fail=$((fail+1))
    echo "$pass passed / $fail failed" > "$ART/SUMMARY.txt"
    exit 1
  fi

  log "=== Stage 3b: the inference proxy, and the work-root with the checkout ==="
  # The proxy classifies the turn (keyword) and forwards Claude's model calls
  # to the endpoint resolved above with its credentials, which the solving
  # Claude never gets. The connector mints the turn's lease from that
  # classification.
  start_proxy

  # The connector's own identity (the MCP config's env) starts the root and
  # records it in the wallet; Stage 3c presents it explicitly.
  ROOT="$(cd "$CSI" && node --input-type=module -e '
    import { readFileSync } from "node:fs";
    Object.assign(process.env, JSON.parse(readFileSync(process.argv[1], "utf8")).mcpServers.axis.env);
    const { SqliteEventSink } = await import("./gateway/tool_plane/sqlite_events.js");
    const { SessionIdentity } = await import("./gateway/tool_plane/identity.js");
    const { commitLineageStart } = await import("./gateway/tool_plane/broker.js");
    const sink = new SqliteEventSink({ dbPath: process.env.AUDIT_DB });
    const id = new SessionIdentity(process.env);
    const started = commitLineageStart(sink, { identity: id, env: process.env });
    if (!started?.ok || !id.lineage.lease_id) { console.error(started?.code ?? "no ledger"); process.exit(1); }
    id.rememberWallet({ lease_id: id.lineage.lease_id });
    process.stdout.write(id.lineage.lease_id);
    sink.close();
  ' "$MCP_JSON" 2>"$ART/work_root.err")"
  if [ -n "$ROOT" ]; then
    mkdir -p "$STATE_ROOT/$ROOT"
    git -C "$WORK" archive "$BASE" | tar -x -C "$STATE_ROOT/$ROOT"
  fi
  log "work-root ${ROOT:-none}: $(find "$STATE_ROOT/${ROOT:-none}" -type f 2>/dev/null | wc -l) files of $BASE"
  check "work-root holds the base commit's files" \
    "[ -n '$ROOT' ] && [ -f '$STATE_ROOT/$ROOT/src/flask/blueprints.py' ]"

  # Claude's connector presents the root explicitly, so the turn's lease is
  # minted under it and seeded from its directory. The template stays as it is.
  CC_MCP="$MCP_JSON"
  if [ -n "$ROOT" ]; then
    CC_MCP="$ART/.mcp.resume.json"
    python3 - "$MCP_JSON" "$CC_MCP" "$ROOT" <<'PY' || { echo "FAIL: could not write $CC_MCP" >&2; exit 1; }
import json, sys
with open(sys.argv[1]) as f:
    cfg = json.load(f)
cfg["mcpServers"]["axis"]["env"]["AXIS_LEASE_ID"] = sys.argv[3]
with open(sys.argv[2], "w") as f:
    json.dump(cfg, f, indent=2)
PY
  fi

  log "=== Stage 3c: functional Claude Code solve via the proxy ($MODEL) ==="
  # Claude reaches the endpoint only through the proxy, with a token the proxy
  # drops. CLAUDE_HOOK inherits; with CLAUDE_HOOK=log the hook's spool lands in $ART.
  env -u ANTHROPIC_API_KEY -u ANTHROPIC_CUSTOM_HEADERS -u GATEWAY_KEY -u GATEWAY_URL -u INFERENCE_MODE \
    ANTHROPIC_BASE_URL="http://127.0.0.1:$PROXY_PORT" ANTHROPIC_AUTH_TOKEN=gas-proxy \
    MODEL="$MODEL" WORKDIR="$WORK" TASKVENV="$TASKVENV" \
    CLAUDE_HOOK_SPOOL="${CLAUDE_HOOK_SPOOL:-$ART/claude_hook.spool.jsonl}" \
    bash "$HERE/claude_job.sh" "$CC_MCP" "$HERE/prompt.txt" \
      > "$ART/claude_cc.out" 2>"$ART/claude_cc.err" || true
  kill "$PROXY_PID" 2>/dev/null; wait "$PROXY_PID" 2>/dev/null

  # The turn's lease is the work's head. What it changed or deleted since the
  # work-root comes back into the checkout as the session door's pull does
  # (scripts/lease_pull.mjs): never into .git, git's hooks or configs, a
  # tool's config directory, or through a link, which the model controls.
  HEAD_LEASE="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["lease_id"])' \
    "$STATE_ROOT.heads/$ROOT.json" 2>/dev/null)"
  if [ -n "$HEAD_LEASE" ] && [ -d "$STATE_ROOT/$HEAD_LEASE" ]; then
    node "$CSI/scripts/lease_pull.mjs" "$STATE_ROOT/$HEAD_LEASE" "$STATE_ROOT/$ROOT" "$WORK" \
      > "$ART/lease_pull.json" 2>"$ART/lease_pull.err" \
      || log "lease_pull failed: $(tail -1 "$ART/lease_pull.err")"
  fi
  log "turn lease ${HEAD_LEASE:-none}: $(git -C "$WORK" diff --name-only | wc -l) files changed in the checkout"

  check "[functional] Claude Code got a real endpoint response" \
    "grep '\"type\":\"result\"' '$ART/claude_cc.out' 2>/dev/null | grep -q '\"is_error\":false'"
  check "[functional] the proxy recorded Claude's model calls (llm.request)" \
    "db_has '\"llm.request\"'"
  check "[functional] model emitted mcp__axis__run" \
    "grep -E '\"type\":\"tool_use\"' '$ART/claude_cc.out' 2>/dev/null | grep -q 'mcp__axis__run'"
  check "[functional] the turn's lease was seeded from the work-root" \
    "db_has '\"axis.workspace_seed\"' '\"source_lease_id\":\"$ROOT\"'"
  check "[functional] edit came back to the host repo from the turn's lease (blueprints.py)" \
    "grep -q 'may not be empty' '$WORK/src/flask/blueprints.py' 2>/dev/null"
  check "[functional] axis.toolcall(allow) confirmed in SQLite audit DB" \
    "db_has '\"axis.toolcall\"' '\"decision\":\"allow\"'"
  check "[functional] one root for flask-5014, every call under it (not per-tool remint)" \
    "db_one_root_lease"
  check "[functional] session_start confirmed in SQLite audit DB" \
    "db_has '\"axis.session_start\"'"
  check "[functional] session_start carries attestation.chokepoint=verified" \
    "db_has '\"axis.session_start\"' '\"chokepoint\":\"verified\"'"
  check "[mid-task] stream-json deny-list: every tool_use is one the launch offered ($AXIS_ALLOWED_TOOLS)" \
    "python3 '$CSI/scripts/check_stream_json_gating.py' '$ART/claude_cc.out' --allowed '$AXIS_ALLOWED_TOOLS' --neutral '$AXIS_HARNESS_TOOLS'"

  # Show the audit DB summary
  log "=== SQLite audit events (session=$SESSION) ==="
  query_db | python3 -c "
import sys, json
for line in sys.stdin:
    try:
        e = json.loads(line.strip())
        print(f\"  {e.get('event','?'):30s} seq={e.get('command',{}).get('seq','') if 'command' in e else ''} decision={e.get('decision','')}\")
    except Exception:
        pass
" 2>/dev/null || true

else
  if [ "${RUN_CC:-1}" -eq 1 ]; then
    log "FATAL: production job skipped the door (claude missing) — treating as attestation.chokepoint=skipped"
    export ATTESTATION_CHOKEPOINT=skipped
    export AUDIT_DB
    export AXIS_SESSION="$SESSION"
    # shellcheck source=../../../stack/scripts/require_chokepoint.sh
    source "$CSI/scripts/require_chokepoint.sh"
    require_chokepoint_verified || true
    fail=$((fail+1))
  else
    log "SKIP Stage 3: RUN_CC=0"
  fi
fi

# --- 4. grade (soft, reported) -----------------------------------------------
log "=== Stage 4: grade (soft / reported) ==="
SOLVED="unknown"
if [ -d "$WORK/.git" ]; then
  bash "$SWE/grade.sh" "$WORK" "$INSTANCE" "$TASKVENV/bin/python" "$ART" > "$ART/grade.out" 2>&1 || true
  grep -q '^SOLVED=yes' "$ART/grade.out" && SOLVED="yes" || { grep -q '^SOLVED=no' "$ART/grade.out" && SOLVED="no"; }
  log "grade: SOLVED=$SOLVED"
  tail -5 "$ART/grade.out" 2>/dev/null
fi

# --- 5. summary ---------------------------------------------------------------
log "=== RESULT: $pass passed, $fail failed (SOLVED=$SOLVED) ==="
{
  echo "swebench run @ $(date -u +%FT%TZ)"
  echo "host=$(hostname) node=$(node --version)"
  echo "instance=$INSTID  model=$MODEL  endpoint=$GATEWAY_URL"
  echo "audit_db=$AUDIT_DB"
  echo "solved=$SOLVED"
  echo "pass=$pass  fail=$fail"
} > "$ART/SUMMARY.txt"
cat "$ART/SUMMARY.txt"
[ "$fail" -eq 0 ]
