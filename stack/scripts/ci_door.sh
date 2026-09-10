#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# D0.2 merge gate: future changes cannot silently remove verification.
# Connector tests + stream-json parser tests + wiring (production runners
# still call the door probe). Does not require Claude or Halo.
# Live Claude e2e stays a Halo runner job (RUN_CC=0 13/0).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$STACK/.." && pwd)"
CONN="$STACK/axis_mcp_connector"
SCRIPTS="$STACK/scripts"
SWE="$ROOT/tests/agent_harness_integrations/claude_code/run_swebench_client.sh"
ITEST="$STACK/run_integration.sh"

need() {
  local f="$1" s="$2"
  if [ ! -f "$f" ]; then
    echo "[ci_door] FAIL: missing $f" >&2
    exit 1
  fi
  if ! grep -qF -- "$s" "$f"; then
    echo "[ci_door] FAIL: $f does not contain: $s" >&2
    exit 1
  fi
}

must_not() {
  local f="$1" s="$2"
  if [ ! -f "$f" ]; then
    echo "[ci_door] FAIL: missing $f" >&2
    exit 1
  fi
  if grep -qF -- "$s" "$f"; then
    echo "[ci_door] FAIL: $f must not contain: $s" >&2
    exit 1
  fi
}

# stack/shared/sqlite_sink.js resolves better-sqlite3 from stack/node_modules
# (Halo Stage 0 installs both trees). Connector npm ci alone is not enough.
install_npm() {
  local dir="$1"
  if [ -d "$dir/node_modules" ]; then
    return 0
  fi
  (
    cd "$dir"
    if [ -f package-lock.json ]; then
      npm ci
    else
      npm install --no-audit --no-fund
    fi
  )
}

install_npm "$STACK"
install_npm "$CONN"
cd "$CONN"
npm test

cd "$SCRIPTS"
python3 -m unittest test_check_stream_json_gating.py

need "$SCRIPTS/attest_tool_gating.sh" "check_stream_json_gating.py"
need "$SCRIPTS/attest_tool_gating.sh" "emit_gating_session_start.mjs"
need "$SCRIPTS/require_chokepoint.sh" "ATTESTATION_CHOKEPOINT"
need "$SWE" "attest_tool_gating.sh"
need "$SWE" "require_chokepoint.sh"
need "$ITEST" "attest_tool_gating.sh"
need "$ITEST" "require_chokepoint.sh"
need "$SCRIPTS/query_refusals.py" "admission.decision"
need "$SCRIPTS/query_refusals.py" "command_error"
need "$SCRIPTS/two_tree_poster.mjs" "lease_revoked"
need "$SCRIPTS/two_tree_poster.mjs" "replay"
need "$SCRIPTS/run_two_tree_poster.sh" "attest_tool_gating.sh"
need "$SCRIPTS/run_two_tree_poster.sh" "require_chokepoint.sh"
need "$SCRIPTS/run_two_tree_poster.sh" "require_policy_digest.sh"
need "$SCRIPTS/run_two_tree_poster.sh" "d4_live_axis.sh"
need "$SCRIPTS/d4_live_axis.sh" "seed_dual_authority_task.mjs"
need "$SCRIPTS/d4_live_axis.sh" "mcp_probe.mjs"
need "$SCRIPTS/d4_live_axis.sh" "revoke_lease.mjs"
need "$STACK/demos/dual_authority_task/task.json" "Investigate suspicious login activity"
need "$STACK/demos/dual_authority_task/task.json" "security-investigation"
need "$STACK/demos/dual_authority_task/task.json" "engineering-flask"
need "$SCRIPTS/run_two_tree_poster.sh" "JOB DID NOT START (D0 abort)"
need "$SCRIPTS/run_two_tree_poster.sh" "JOB DID NOT START (H0 abort)"
need "$SCRIPTS/state_isolation_demo.mjs" "cross_lease_state"
need "$SCRIPTS/state_isolation_demo.mjs" "can this state be shared"
need "$SCRIPTS/require_policy_digest.sh" "EXPECTED_POLICY_DIGEST"
need "$SCRIPTS/require_policy_digest.sh" "tpm_policy_quote.sh"
need "$SCRIPTS/require_policy_digest.sh" "emit_policy_digest_session_start.mjs"
need "$SCRIPTS/require_policy_digest.sh" ".digest"
need "$STACK/platforms/halo/axis-policy-native.digest" "sha256:"
need "$SCRIPTS/h0_try_start.sh" "require_policy_digest.sh"
need "$SCRIPTS/h0_try_start.sh" "mcp_probe.mjs"
need "$SCRIPTS/h0_try_start.sh" "JOB DID NOT START (H0 abort)"
need "$SCRIPTS/h0_try_start.sh" "Policy file to start with"
must_not "$SCRIPTS/h0_try_start.sh" "export ATTESTATION_CHOKEPOINT=verified"
need "$SCRIPTS/tpm_policy_quote.sh" "pcrextend"
need "$SCRIPTS/hash_policy.mjs" "--check"
need "$SWE" "require_policy_digest.sh"
need "$SWE" "POLICY_DIGEST_REQUIRED=1"
need "$SWE" "axis-swebench.yaml.tmpl"
need "$ITEST" "require_policy_digest.sh"
need "$SCRIPTS/policy_digest_demo.mjs" "must not start"

PIN="$STACK/platforms/halo/axis-policy-native.digest"
YAML="$STACK/platforms/halo/axis-policy-native.yaml"
actual="$(node "$SCRIPTS/hash_policy.mjs" "$YAML" | tr -d '\r\n')"
expected="$(grep -E '^sha256:[0-9a-f]{64}' "$PIN" | head -1 | tr -d '\r')"
if [ "$actual" != "$expected" ]; then
  echo "[ci_door] FAIL: pin $expected != hashed $YAML $actual" >&2
  exit 1
fi

SWE_DIR="$(dirname "$SWE")"
SWE_TMPL="$SWE_DIR/axis-swebench.yaml.tmpl"
SWE_PIN="$SWE_DIR/axis-swebench.yaml.tmpl.digest"
need "$SWE_PIN" "sha256:"
swe_actual="$(node "$SCRIPTS/hash_policy.mjs" "$SWE_TMPL" | tr -d '\r\n')"
swe_expected="$(grep -E '^sha256:[0-9a-f]{64}' "$SWE_PIN" | head -1 | tr -d '\r')"
if [ "$swe_actual" != "$swe_expected" ]; then
  echo "[ci_door] FAIL: pin $swe_expected != hashed $SWE_TMPL $swe_actual" >&2
  exit 1
fi

echo "[ci_door] PASS"
