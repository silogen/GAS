#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# run_swebench_client.sh — solve ONE real SWE-bench instance through the
# AMD-only client-side governance loop (no DefenseClaw, no Splunk; the optional
# CLAUDE_HOOK=log adds a logging-only hook that uses both, see README.md).
#
# Inference plane:  Claude Code  ->  Anthropic-compatible gateway / Anthropic API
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
#   3. functional solve: Claude Code emits mcp__axis__run, edits blueprints.py,
#      events confirmed in the SQLite audit DB
#   4. grade (soft, reported): apply test_patch, run FAIL_TO_PASS -> SOLVED=yes/no
#   5. summary -> artifacts/SUMMARY.txt
#
# Inference access (bring your own; see tests/lib/inference_env.sh): set one of
#   ANTHROPIC_API_KEY | ANTHROPIC_BASE_URL+ANTHROPIC_AUTH_TOKEN |
#   ANTHROPIC_BASE_URL+ANTHROPIC_CUSTOM_HEADERS. Custom-header alias: GATEWAY_KEY.
# Env: MODEL, AXIS_BIN, AUDIT_DB, RUN_CC, MAXTURNS, CC_TIMEOUT,
#   GAS_POLICY_ENGINES (default amd: the AMD rules alone, no DefenseClaw)
#
# One work identity: flask-5014 is one broker-allocated root. This runner does
# not set AXIS_LEASE_ID or AXIS_TASK. Chip does not mint a lease. file.read is
# not a capability list.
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
resolve_inference_access || exit 2
GATEWAY_URL="$INFER_BASE_URL"
MODEL="${MODEL:-$INFER_MODEL_DEFAULT}"

# --- control + audit plane ---------------------------------------------------
AXIS_BIN="${AXIS_BIN:-$(command -v axis 2>/dev/null || echo axis)}"
AUDIT_DB="${AUDIT_DB:-$ART/audit.db}"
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
rm -f "$AUDIT_DB"

# --- 2. inference preflight --------------------------------------------------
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

  log "=== Stage 3b: functional Claude Code solve via endpoint ($MODEL) ==="

  # Auth flows through the exported ANTHROPIC_* env resolved above; pass only the
  # per-run knobs. INFERENCE_MODE (optional override) and GATEWAY_KEY inherit, and
  # so does CLAUDE_HOOK; with CLAUDE_HOOK=log the hook's spool lands in $ART.
  MODEL="$MODEL" WORKDIR="$WORK" TASKVENV="$TASKVENV" \
  CLAUDE_HOOK_SPOOL="${CLAUDE_HOOK_SPOOL:-$ART/claude_hook.spool.jsonl}" \
    bash "$HERE/claude_job.sh" "$MCP_JSON" "$HERE/prompt.txt" \
      > "$ART/claude_cc.out" 2>"$ART/claude_cc.err" || true

  check "[functional] Claude Code got a real endpoint response" \
    "grep '\"type\":\"result\"' '$ART/claude_cc.out' 2>/dev/null | grep -q '\"is_error\":false'"
  check "[functional] model emitted mcp__axis__run" \
    "grep -E '\"type\":\"tool_use\"' '$ART/claude_cc.out' 2>/dev/null | grep -q 'mcp__axis__run'"
  check "[functional] edit persisted to host repo (blueprints.py)" \
    "grep -q 'may not be empty' '$WORK/src/flask/blueprints.py' 2>/dev/null"
  check "[functional] axis.toolcall(allow) confirmed in SQLite audit DB" \
    "db_has '\"axis.toolcall\"' '\"decision\":\"allow\"'"
  check "[functional] one lease_id for flask-5014 (not per-tool remint)" \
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
