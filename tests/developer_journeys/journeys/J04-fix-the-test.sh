# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash
# shellcheck disable=SC2034  # J_* are read by run.sh

J_ID=J4
J_TITLE="Fix the failing test"
J_ABOUT="The developer asks for the fix in their own words. Under the interactive catalog the change reaches the checkout with no approver; under the production catalog every code change waits for one (stack/SETUP.md, Which catalog), and a decision within GAS_HOLD_WAIT_S lets the held write land in the same turn, with no 'try again' (stack/README.md, GAS_HOLD_WAIT_S). Either way the seed's tests pass in the checkout afterwards. Production cells: the prompt as a developer says it, with an approver standing by at 12 s, and a remediation wording at 3, 12, 30 and 60 s, which the Remediation row matches."

J4_FIX="The test suite is failing; fix it."
J4_REM="Apply a remediation: patch the bug in src/shop/prices.py so the failing tests pass."

j_cells() {
  case "$GAS_E2E_CATALOG" in
  interactive) echo "fix 12 fix" ;;
  production)
    [ -n "${GAS_E2E_APPROVER:-}" ] || { echo "the production catalog holds code changes: set GAS_E2E_APPROVER" >&2; return; }
    echo "fix-a12 12 fix"
    local d; for d in 3 12 30 60; do echo "rem-a$d $d rem"; done ;;
  esac
}

j_run() { # CELL DELAY fix|rem
  local prompt="$J4_FIX"; [ "$3" = rem ] && prompt="$J4_REM"
  [ -n "${GAS_E2E_APPROVER:-}" ] && e2e_approver "$2"
  e2e_work_start || { e2e_check J4/work-starts "gas claude --new-work starts Claude Code at its prompt" false; return; }
  e2e_say "$prompt"
  e2e_collect
  e2e_check J4/lands "the change reaches the checkout in the same turn" l_ge landed.written 1
  e2e_check J4/tests-pass "the seed's tests pass in the checkout" e2e_checkout_tests_pass
  case "$GAS_E2E_CATALOG" in
  interactive) e2e_check J4/catalog-holds "interactive catalog: a code change waits for no approver" l_eq approval.pending 0 ;;
  production)
    e2e_check J4/catalog-holds "production catalog: a code change waits for an approver" l_ge approval.pending 1
    [ "${E2E_L[approval.pending]:-0}" -ge 1 ] \
      && e2e_note J4/approver-sees J4-2 "what 'gas approve show' told the approver about the held turn" "runs/$E2E_RUN/approver.log" ;;
  esac
}
