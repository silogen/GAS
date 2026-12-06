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
CONN="$STACK/gateway/tool_plane"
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
cd "$STACK"
npm test

cd "$SCRIPTS"
python3 -m unittest test_check_stream_json_gating.py
bash "$SCRIPTS/wrap_required.test.sh"
bash "$SCRIPTS/count_live_sandboxes.test.sh"
refuse_out="$(node "$SCRIPTS/mcp_unix_probe.mjs" --refuse -- echo RECEIPT_OK)"
printf '%s' "$refuse_out" | grep -q NO_RECEIPT_NO_AXIS

need "$SCRIPTS/attest_tool_gating.sh" "check_stream_json_gating.py"
need "$SCRIPTS/attest_tool_gating.sh" "emit_gating_session_start.mjs"
need "$SCRIPTS/attest_tool_gating.sh" "axis_product_launch_prep"
need "$SCRIPTS/tool_gating.env.sh" "axis_product_launch_prep"
need "$SCRIPTS/tool_gating.env.sh" "axis_seal_config"
need "$SCRIPTS/wrap_agent_axis.sh" "AXIS_WRAP_REQUIRED"
need "$SCRIPTS/wrap_agent_axis.sh" "AXIS_CHANNEL_SOCK"
need "$SCRIPTS/wrap_agent_axis.sh" "pre-opened fd"
need "$STACK/HARDWIRE.md" "SCM_RIGHTS"
need "$STACK/isolation_sandbox/crates/sandbox-runner/src/lib.rs" "StartHarness"
need "$STACK/HARDWIRE.md" "HARNESS_IN_VM"
need "$STACK/HARDWIRE.md" '`HARNESS_IN_VM=1` is the product default'
need "$STACK/gateway/tool_plane/session_sandbox.js" "needs HARNESS_ARGV"
need "$STACK/isolation_sandbox/crates/sandbox-helper/src/helper.rs" "start_harness without a broker receipt"
need "$STACK/broker/protocol.js" "harness.redeem"
need "$STACK/platforms/halo/smoke.sh" "HARNESS_IN_VM=0"
need "$SCRIPTS/example_traces/run.sh" "HARNESS_IN_VM=0"
need "$SCRIPTS/halo_claude_ingress_e2e.sh" "HARNESS_IN_VM=0"
need "$SCRIPTS/halo_claude_sibling_revoke_liveb.sh" "HARNESS_IN_VM=0"
need "$SCRIPTS/tool_gating.env.sh" "axis_product_stage3_defaults"
need "$STACK/gateway/unified_server.js" "applyProductHarnessDefaults"
need "$ROOT/ARCHITECTURE_SEATS.md" "lease.{id}.sock"
need "$ROOT/tests/agent_harness_integrations/claude_code/claude_job.sh" "HARNESS_IN_VM=0"
must_not "$STACK/HARDWIRE.md" "Until fd-passing ships"
need "$STACK/HARDWIRE.md" "The wrap needs root to start"
need "$STACK/HARDWIRE.md" "Completions are messages only."
need "$STACK/gateway/inference_plane/test/harness_channel.test.js" "a harness in the VM is refused anything but a message request"
need "$STACK/gateway/inference_plane/test/harness_channel.test.js" "never reach the provider"
need "$STACK/WINDOWS.md" "hvsocket"
need "$STACK/WINDOWS.md" "/mnt/c"
need "$STACK/isolation_sandbox/crates/sandbox-protocol/src/runner.rs" "HARNESS_VSOCK_PORT"
need "$STACK/isolation_sandbox/crates/sandbox-protocol/src/runner.rs" "GUEST_HARNESS_UID"
need "$STACK/isolation_sandbox/crates/sandbox-helper/src/harness_forward.rs" "MAX_HARNESS_BYTES"
need "$STACK/isolation_sandbox/crates/axis-channel/src/main.rs" "messages-probe"
need "$STACK/isolation_sandbox/crates/axis-channel/src/main.rs" "connect-probe"
need "$STACK/isolation_sandbox/helper.example.json" "harness_http_unix"
need "$STACK/gateway/unified_server.js" "GATEWAY_CHANNEL"
need "$STACK/gateway/unified_server.js" "HARNESS_IN_VM"
need "$STACK/gateway/tool_plane/session_sandbox.js" "startHarness"
need "$STACK/gateway/tool_plane/session_sandbox.js" "sk-ant-guest-proxy"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "harness.log"
need "$STACK/isolation_sandbox/crates/sandbox-helper/src/backend.rs" "harness.ext4"
need "$STACK/isolation_sandbox/guest/sandbox-attach" "ro /dev/vdd"
need "$STACK/isolation_sandbox/guest/Containerfile" "--uid 10000"
need "$STACK/HARDWIRE.md" "uid 10000"
need "$STACK/HARDWIRE.md" "CLAUDE_CONFIG_DIR is not Stage 3"
need "$STACK/HARDWIRE.md" "10001:0700"
need "$STACK/HARDWIRE.md" "Per-lease channels."
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "llm.request"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "invalid-negative"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" '[ "$DAC_C" = EACCES ]'
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "not wrap_agent_axis.sh"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "invalid-negative: leak check"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "EROFS"
need "$SCRIPTS/count_live_sandboxes.py" "empty sandbox list"
need "$SCRIPTS/count_live_sandboxes.py" "handles is null"
need "$SCRIPTS/claude_nonet_startup_dryrun.sh" "invalid-negative"
need "$SCRIPTS/claude_nonet_startup_dryrun.sh" "unshare -rn"
need "$SCRIPTS/verify_claude_harness_vm.mjs" "llm.request"
need "$STACK/HARDWIRE.md" "messages-probe is not Claude"
need "$STACK/HARDWIRE.md" "no receipt → AXIS"
need "$STACK/HARDWIRE.md" "migration path, not layers"
need "$STACK/HARDWIRE.md" "other than session completions"
need "$STACK/HARDWIRE.md" "session-granularity"
need "$STACK/HARDWIRE.md" "inject not prompt"
need "$STACK/HARDWIRE.md" "Phase C must not pass on M1"
need "$STACK/HARDWIRE.md" "before injected run"
need "$SCRIPTS/mcp_unix_probe.mjs" "NO_RECEIPT_NO_AXIS"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "Phase B: 10240"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "/harness/bin/claude"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "before injected run"
need "$SCRIPTS/pack_claude_harness_tree.sh" "/harness/bin/node"
need "$SCRIPTS/pack_claude_harness_tree.sh" "bin/claude"
need "$SCRIPTS/pack_claude_harness_tree.sh" "package.json"
need "$SCRIPTS/pack_claude_harness_tree.sh" "ELF"
must_not "$SCRIPTS/pack_claude_harness_tree.sh" "npm root -g"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "CLAUDE_HARNESS_TREE unset"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "harness_size_mib"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "Phase C: revoke(Testing)"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "in-flight AXIS finished after revoke"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "expected-success"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "completions still up after revoke"
need "$SCRIPTS/mcp_unix_probe.mjs" "--expect-blocked"
need "$SCRIPTS/mcp_unix_probe.mjs" "--authority"
need "$SCRIPTS/mcp_unix_probe.mjs" "--channel-lease"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "--channel-lease L103"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "lease.L103.sock"
need "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "session channel authority=1 acts on the turn's own row, not L103"
need "$STACK/gateway/unified_server.js" "bindLeaseChannels"
need "$STACK/gateway/unified_server.js" "lease channel is not minted"
need "$STACK/gateway/tool_plane/session_sandbox.js" "guest cannot raise assurance"
need "$STACK/shared/lease_authority.js" "writer_lease_revoked"
need "$CONN/test/writer_liveness.test.js" "writer DRAINING after freeze refuses writer_lease_revoked"
need "$STACK/isolation_sandbox/crates/sandbox-helper/src/harness_forward.rs" "standing_fuzz_random_payloads_copy_exactly_upto_max"
need "$STACK/isolation_sandbox/crates/sandbox-helper/src/helper.rs" "backend/assurance are host-attributed"
need "$STACK/HARDWIRE.md" "writer lease is ACTIVE"
need "$STACK/HARDWIRE.md" "guest cannot raise assurance"
need "$SCRIPTS/verify_claude_harness_vm.mjs" "REQUIRE_FIRECRACKER"
must_not "$SCRIPTS/halo_claude_revoke_e2e.sh" "HARNESS_IN_VM=1"
must_not "$SCRIPTS/halo_claude_sibling_revoke_e2e.sh" "HARNESS_IN_VM=1"
need "$SCRIPTS/halo_claude_e2e.sh" "HARNESS_IN_VM=0"
need "$SCRIPTS/halo_claude_unified_e2e.sh" "HARNESS_IN_VM=0"
need "$SCRIPTS/halo_claude_perturn_e2e.sh" "HARNESS_IN_VM=0"
need "$SCRIPTS/halo_claude_revoke_e2e.sh" "HARNESS_IN_VM=0"
need "$SCRIPTS/halo_claude_sibling_revoke_e2e.sh" "HARNESS_IN_VM=0"
need "$SCRIPTS/halo_claude_session_microvm_e2e.sh" "HARNESS_IN_VM=0"
must_not "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "|| echo 0"
must_not "$SCRIPTS/claude_nonet_startup_dryrun.sh" "SKIP unshare -n"
must_not "$SCRIPTS/halo_claude_harness_vm_e2e.sh" "AXIS_WRAP_REQUIRED=1"
must_not "$SCRIPTS/halo_claude_session_microvm_e2e.sh" "HARNESS_IN_VM=1"
need "$STACK/gateway/unified_server.js" "SCM_RIGHTS"
need "$STACK/isolation_sandbox/crates/axis-channel/src/preload.c" "SCM_RIGHTS"
need "$STACK/isolation_sandbox/crates/axis-channel/src/mint.rs" "ScmRights"
need "$STACK/gateway/channel.test.js" "fails closed without axis-channel"
need "$SCRIPTS/probe_launcher_settings.sh" "invalid-negative"
need "$SCRIPTS/probe_launcher_settings.sh" "settings.json"
need "$SCRIPTS/wrap_required.test.sh" "wrap-absent"
need "$SCRIPTS/wrap_required.test.sh" "AXIS_CHANNEL_SOCK"
must_not "$SCRIPTS/halo_claude_e2e.sh" "GATEWAY_CHANNEL=1"
must_not "$SCRIPTS/halo_claude_unified_e2e.sh" "GATEWAY_CHANNEL=1"
must_not "$SCRIPTS/halo_claude_perturn_e2e.sh" "GATEWAY_CHANNEL=1"
must_not "$SCRIPTS/halo_claude_revoke_e2e.sh" "GATEWAY_CHANNEL=1"
must_not "$SCRIPTS/halo_claude_sibling_revoke_e2e.sh" "GATEWAY_CHANNEL=1"
must_not "$SCRIPTS/halo_claude_session_microvm_e2e.sh" "GATEWAY_CHANNEL=1"
must_not "$ROOT/tests/agent_harness_integrations/claude_code/claude_job.sh" "GATEWAY_CHANNEL=1"
must_not "$STACK/platforms/halo/axis-policy-agent-host.yaml" "Until the gateway hands down"
need "$STACK/platforms/halo/axis-policy-agent-host.yaml" "127.0.0.1"
need "$STACK/platforms/halo/axis-policy-agent-host.yaml" "~/.claude"
must_not "$STACK/platforms/halo/axis-policy-agent-host.yaml" "pypi.org"
need "$SCRIPTS/halo_claude_e2e.sh" "wrap_agent_axis.sh"
need "$SCRIPTS/halo_claude_e2e.sh" "axis_product_launch_prep"
need "$SCRIPTS/halo_claude_unified_e2e.sh" "axis_product_launch_prep"
need "$SCRIPTS/halo_claude_perturn_e2e.sh" "axis_product_launch_prep"
need "$SCRIPTS/halo_claude_revoke_e2e.sh" "axis_product_launch_prep"
need "$SCRIPTS/halo_claude_session_microvm_e2e.sh" "axis_product_launch_prep"
need "$SCRIPTS/halo_claude_sibling_revoke_e2e.sh" "axis_product_launch_prep"
must_not "$SCRIPTS/halo_claude_e2e.sh" "AXIS_WRAP_REQUIRED=1"
must_not "$SCRIPTS/halo_claude_unified_e2e.sh" "AXIS_WRAP_REQUIRED=1"
need "$STACK/isolation_sandbox/crates/sandbox-helper/src/backend.rs" "O_DIRECTORY"
need "$STACK/isolation_sandbox/crates/sandbox-helper/src/backend.rs" "bind-to-temp-then-rename"
need "$SCRIPTS/require_chokepoint.sh" "ATTESTATION_CHOKEPOINT"
need "$SWE" "attest_tool_gating.sh"
need "$SWE" "require_chokepoint.sh"
need "$ITEST" "attest_tool_gating.sh"
need "$ITEST" "require_chokepoint.sh"
need "$ITEST" "axis_product_launch_prep"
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
need "$STACK/demos/dual_authority_task/task.json" "Blueprint name-validation bug"
need "$STACK/demos/dual_authority_task/task.json" "issue-interpretation"
need "$STACK/demos/dual_authority_task/task.json" "engineering-flask"
need "$STACK/demos/dual_authority_task/task.json" "tee interpretation.md"
must_not "$STACK/demos/dual_authority_task/task.json" "/dev/null"
need "$STACK/demos/dual_authority_task/task.json" "INTERPRETATION_RAN"
need "$STACK/demos/dual_authority_task/task.json" "Interpret the bug report"
need "$STACK/demos/dual_authority_task/workspace/issue-5014.md" "root cause"
need "$SCRIPTS/build_authorities.mjs" "jobs[] -> authorities[]"
need "$SCRIPTS/build_authorities.mjs" "sibling roots"
need "$SCRIPTS/seed_dual_authority_task.mjs" "build_authorities.mjs"
need "$SCRIPTS/seed_dual_authority_task.mjs" "authority builder"
need "$SCRIPTS/seed_dual_authority_task.mjs" "LEASE_OP.mint"
need "$STACK/demos/dual_authority_task/task.json" "jobs"
need "$SCRIPTS/d4_live_axis.sh" "interpretation authority removed"
need "$SCRIPTS/run_two_tree_poster.sh" "selective authority revocation"
need "$SCRIPTS/eval_work_preservation.sh" "revoke(L-A)"
need "$SCRIPTS/eval_work_preservation.sh" "mint(L-C)"
need "$SCRIPTS/eval_work_preservation.sh" "run_lb_tests.py"
need "$SCRIPTS/eval_work_preservation.sh" "TEST_SEC"
need "$STACK/demos/eval_work_preservation/run_lb_tests.py" "TEST_STEP"
need "$SCRIPTS/seed_eval_work_preservation.mjs" "run_lb_tests.py"
need "$SCRIPTS/eval_work_preservation_metrics.mjs" "less work replayed"
need "$SCRIPTS/seed_eval_work_preservation.mjs" "INTERPRETATION_V1"
need "$SCRIPTS/eval_llm_nudge.mjs" "energy_joules"
need "$SCRIPTS/m1_from_dual_task.mjs" "interpretation.md still on disk"
need "$SCRIPTS/m1_from_dual_task.mjs" "not_nameable"
need "$ROOT/CAPABILITY_DEMO.md" "The scenario is scripted, however the enforcement is real."
need "$SCRIPTS/capability_demo.sh" "There is no \"all\" command"
need "$SCRIPTS/capability_demo.sh" "CAPABILITY DEMO"
need "$SCRIPTS/capability_demo.sh" "SWE_AUDIT_DB"
need "$SCRIPTS/capability_demo.sh" "wrong policy started"
need "$STACK/Makefile" "There is no make all"
need "$SCRIPTS/run_two_tree_poster.sh" "m1_from_dual_task.mjs"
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
need "$STACK/shared/authority_chain.js" "prev_hash"
need "$STACK/gateway/tool_plane/broker.js" "No receipt"
need "$STACK/gateway/tool_plane/run_handler.js" "commitRunAdmit"
need "$STACK/shared/wallet.js" "Not a grant"
need "$STACK/shared/wallet.js" "user × tenant × workspace"
need "$STACK/shared/wallet.js" "Resume never attaches"
need "$STACK/gateway/tool_plane/identity.js" "walletCandidates"
must_not "$STACK/gateway/tool_plane/identity.js" "walletLookup"
need "$STACK/gateway/tool_plane/identity.js" "do not fall back to ./audit.wallet.json"
need "$STACK/gateway/tool_plane/run_handler.js" "rememberWallet"
need "$STACK/gateway/tool_plane/broker.js" "resume_unresolved"
need "$STACK/shared/lease_authority.js" "listResumableRoots"
need "$STACK/shared/lease_authority.js" "COMPLETING"
need "$STACK/shared/in_flight.js" "killInFlight"
need "$CONN/test/resume_explicit.test.js" "empty wallet still refuses"
need "$CONN/test/wallet.test.js" "revoked wallet hit still refuses"
need "$CONN/test/wallet.test.js" "anti-attach"
need "$ROOT/TESTING_TODO.md" "nvm use 22"
need "$STACK/catalog/deskside.catalog.json" "authority_boundary"
need "$STACK/shared/catalog.js" "label names and descriptions only"
need "$STACK/shared/catalog_admit.js" "catalog_require_approval"
need "$STACK/gateway/tool_plane/test/catalog_admit.test.js" "selector does not mint"
need "$SCRIPTS/jev_broker_poster.mjs" "Remediation must never mint"
need "$STACK/demos/jev_broker_poster/consult.replay.json" "/api/v1/inspect/tool"
must_not "$STACK/demos/jev_broker_poster/consult.replay.json" "target_lease_id"
need "$STACK/gateway/tool_plane/catalog_session.js" "A session is never admitted at its start"
need "$STACK/shared/gas_profile.js" "REMOVED_SETTINGS"
need "$STACK/shared/gas_profile.js" "GAS_PROFILE=production refused"
need "$STACK/shared/selector_replay.js" "does not match prompt"
need "$STACK/catalog/deskside.catalog.digest" "sha256:"
must_not "$STACK/gateway/tool_plane/server.js" "runCatalogAdmit"
need "$STACK/gateway/tool_plane/broker.js" "commitCatalogChildren"
need "$STACK/gateway/tool_plane/test/catalog_session.test.js" "a turn's catalog children are minted under the turn lease"
need "$STACK/gateway/tool_plane/broker.js" "AXIS_HANDLE_ID is ignored"
need "$STACK/gateway/tool_plane/disposition.js" "stale_epoch"
need "$STACK/shared/sqlite_sink.js" "handle_id without lease_id"
need "$STACK/gateway/tool_plane/test/handle_epoch.test.js" "stale_epoch is not lease_revoked"
need "$STACK/gateway/tool_plane/broker.js" "commitLineageStart"
need "$STACK/gateway/tool_plane/broker.js" "presented id is lookup, not mint"
need "$STACK/shared/lineage.js" "Omitted lease_id stays null"
need "$STACK/gateway/tool_plane/test/broker_root.test.js" "unknown_lease is not lease_revoked"
need "$STACK/shared/swebench_lease.js" "Does not mint file.read"
need "$STACK/gateway/tool_plane/test/swebench_one_lease.test.js" "one broker root"
need "$SCRIPTS/swebench_one_lease_poster.mjs" "file.read is not minted"
need "$SWE" "db_one_root_lease"
need "$SWE" "SWE-bench is one broker root"
need "$ROOT/tests/agent_harness_integrations/claude_code/mcp.json.tmpl" "AXIS_WORKSPACE"
must_not "$ROOT/tests/agent_harness_integrations/claude_code/mcp.json.tmpl" "AXIS_LEASE_ID"
must_not "$ROOT/tests/agent_harness_integrations/claude_code/mcp.json.tmpl" "AXIS_TASK"
must_not "$ROOT/tests/agent_harness_integrations/claude_code/mcp.json.tmpl" "file.read"

PIN="$STACK/platforms/halo/axis-policy-native.digest"
YAML="$STACK/platforms/halo/axis-policy-native.yaml"
actual="$(node "$SCRIPTS/hash_policy.mjs" "$YAML" | tr -d '\r\n')"
expected="$(grep -E '^sha256:[0-9a-f]{64}' "$PIN" | head -1 | tr -d '\r')"
if [ "$actual" != "$expected" ]; then
  echo "[ci_door] FAIL: pin $expected != hashed $YAML $actual" >&2
  exit 1
fi

need "$STACK/catalog/interactive.catalog.json" "\"approval\": \"require_approval\""
must_not "$STACK/catalog/interactive.catalog.json" "\"label\": \"Remediation\""
for name in deskside interactive; do
  CATALOG="$STACK/catalog/$name.catalog.json"
  CATALOG_PIN="$STACK/catalog/$name.catalog.digest"
  need "$CATALOG_PIN" "sha256:"
  cat_actual="$(node "$SCRIPTS/hash_policy.mjs" "$CATALOG" | tr -d '\r\n')"
  cat_expected="$(grep -E '^sha256:[0-9a-f]{64}' "$CATALOG_PIN" | head -1 | tr -d '\r')"
  if [ "$cat_actual" != "$cat_expected" ]; then
    echo "[ci_door] FAIL: catalog pin $cat_expected != hashed $CATALOG $cat_actual" >&2
    exit 1
  fi
done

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

if ! node "$SCRIPTS/build_authorities.mjs" --self-test; then
  echo "[ci_door] FAIL: authority builder self-test" >&2
  exit 1
fi

if ! node "$SCRIPTS/eval_work_preservation_metrics.mjs" --self-test; then
  echo "[ci_door] FAIL: work-preservation metrics self-test" >&2
  exit 1
fi

if ! node "$SCRIPTS/jev_broker_poster.mjs"; then
  echo "[ci_door] FAIL: jev_broker_poster replay" >&2
  exit 1
fi

if ! node "$SCRIPTS/swebench_one_lease_poster.mjs"; then
  echo "[ci_door] FAIL: swebench_one_lease_poster" >&2
  exit 1
fi

FIX="$(mktemp -d)"
mkdir -p "$FIX/audit.state/L-A" "$FIX/audit.state/L-B"
printf 'root cause: rewritten name, per the withdrawn interpretation\n' \
  >"$FIX/audit.state/L-A/interpretation.md"
printf '%s\n' '{"interpretation":{"lease_id":"L-A"},"engineering":{"lease_id":"L-B"}}' >"$FIX/derived.json"
: >"$FIX/audit.db"
if ! node "$SCRIPTS/m1_from_dual_task.mjs" "$FIX" | grep -q "m1-from-dual-task: PASS"; then
  echo "[ci_door] FAIL: m1_from_dual_task fixture must PASS with leftover interpretation.md" >&2
  rm -rf "$FIX"
  exit 1
fi
cp "$FIX/audit.state/L-A/interpretation.md" "$FIX/audit.state/L-B/interpretation.md"
if node "$SCRIPTS/m1_from_dual_task.mjs" "$FIX" >/dev/null 2>&1; then
  echo "[ci_door] FAIL: m1 must fail if engineering holds a copy of the notes" >&2
  rm -rf "$FIX"
  exit 1
fi
rm -f "$FIX/audit.state/L-B/interpretation.md" "$FIX/audit.state/L-A/interpretation.md"
if node "$SCRIPTS/m1_from_dual_task.mjs" "$FIX" >/dev/null 2>&1; then
  echo "[ci_door] FAIL: m1 must fail when interpretation.md is missing" >&2
  rm -rf "$FIX"
  exit 1
fi
rm -rf "$FIX"

echo "[ci_door] PASS"
