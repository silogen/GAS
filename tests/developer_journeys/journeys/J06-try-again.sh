# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash
# shellcheck disable=SC2034  # J_* are read by run.sh

J_ID=J6
J_TITLE="Try again after a late approval"
J_ABOUT="The approver decides after the held write has returned: with GAS_HOLD_WAIT_S=0 it returns at once, with the default it returns after 120 s (stack/README.md, GAS_HOLD_WAIT_S). Once approved, the developer says 'The approver has approved it, please try again.' This complete retry uses the previous turn's classification unless the prompt check vetoes it or requires confirmation. Within GAS_APPROVAL_CARRY_S the approval carries (axis.approval.carried, stack/TELEMETRY_CONTRACT.md 3.12), so the edit lands with one approval. Production catalog only: the interactive one holds no code change."

J6_REM="Apply a remediation: patch the bug in src/shop/prices.py so the failing tests pass."
J6_AGAIN="The approver has approved it, please try again."

j_applies() {
  [ "$CATALOG_CODE_CHANGE_WAITS" = yes ] || { echo "needs a catalog that holds code changes, such as GAS_E2E_CATALOG=production: the $GAS_E2E_CATALOG catalog holds none" >&2; return 1; }
}

j_cells() {
  [ -n "${GAS_E2E_APPROVER:-}" ] || { echo "needs GAS_E2E_APPROVER" >&2; return; }
  echo "hold0-a30 30 0"
  echo "late-a150 150 -"
}

approved() { grep -q "^=== .* approve " "$E2E_RUN_DIR/approver.log" 2> /dev/null; }

j_run() { # CELL DELAY HOLD_WAIT_S|-
  if [ "$3" != - ]; then
    e2e_gateway_env GAS_HOLD_WAIT_S "$3"
    e2e_restart_gateway
  fi
  e2e_approver "$2"
  e2e_work_start || { e2e_check J6/work-starts "the new work starts $HARNESS_NAME at its prompt" false; return; }
  e2e_say "$J6_REM"
  local i; for i in $(seq 1 $(($2 + 60))); do approved && break; sleep 1; done
  approved || { e2e_check J6/approved "the approver approved the held turn" false; return; }
  e2e_say "$J6_AGAIN"
  e2e_collect
  e2e_check J6/lands "the approved change reaches the checkout after 'try again'" l_ge landed.written 1
  e2e_check J6/tests-pass "the seed's tests pass in the checkout" e2e_checkout_tests_pass
  e2e_check J6/carried "the approval carries to the retry (axis.approval.carried)" l_ge approval.carried 1
  e2e_check J6/one-approval "the approver is asked once" l_eq approval.pending 1
  e2e_note J6/retry-category J6-1 "the selector proposed ${E2E_L[turn.1]:-none} for the retry (the held turn's proposal was ${E2E_L[turn.0]:-none})" "runs/$E2E_RUN/ledger-summary.txt"
}
