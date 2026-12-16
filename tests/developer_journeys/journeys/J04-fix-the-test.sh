# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash
# shellcheck disable=SC2034  # J_* are read by run.sh

J_ID=J4
J_TITLE="Fix the failing test"
J_ABOUT="The developer asks for the fix in their own words. Under the interactive catalog the change reaches the checkout with no approver; under the production catalog every code change waits for one (stack/SETUP.md, Which catalog), and a decision within GAS_HOLD_WAIT_S lets the held write land in the same turn, with no 'try again' (stack/README.md, GAS_HOLD_WAIT_S). Either way the seed's tests pass in the checkout afterwards. With GAS_TURN_STAGING omitted or on, the default, the write goes into the turn's staging and reaches the checkout only through a release (stack/README.md, GAS_TURN_STAGING). Production cells: the prompt as a developer says it, with an approver standing by at 12 s, and a remediation wording at 3, 12, 30 and 60 s, which the Remediation row matches. With an approver, a held cell under either catalog: the approver puts the work's releases on hold once the session starts (gas-approve hold), so the release waits for the approver, who approves it by its digest at 12 s."

J4_FIX="The test suite is failing; fix it."
J4_REM="Apply a remediation: patch the bug in src/shop/prices.py so the failing tests pass."

j_cells() {
  if [ "$CATALOG_CODE_CHANGE_WAITS" = no ]; then
    echo "fix 12 fix"
    [ -n "${GAS_E2E_APPROVER:-}" ] && echo "held-a12 12 fix"
    return
  fi
  [ -n "${GAS_E2E_APPROVER:-}" ] || { echo "the $GAS_E2E_CATALOG catalog holds code changes: set GAS_E2E_APPROVER" >&2; return; }
  echo "fix-a12 12 fix"
  local d; for d in 3 12 30 60; do echo "rem-a$d $d rem"; done
  echo "held-a12 12 fix"
}

# The approver holds the live session's releases.
j4_hold() {
  local session
  session="$(e2e_session_id)" || { echo "no live session in gas status"; return 1; }
  "$E2E_RESULTS/approve-as" hold "$session" "J4 held cell: every release waits for the approver" \
    > "$E2E_RUN_DIR/hold.txt" 2>&1 || { cat "$E2E_RUN_DIR/hold.txt"; return 1; }
}

j_run() { # CELL DELAY fix|rem
  local prompt="$J4_FIX"; [ "$3" = rem ] && prompt="$J4_REM"
  local held=""; [[ "$1" == held-* ]] && held=1
  [ -n "${GAS_E2E_APPROVER:-}" ] && e2e_approver "$2"
  e2e_work_start || { e2e_check J4/work-starts "the new work starts $HARNESS_NAME at its prompt" false; return; }
  local staging=""; e2e_staging_on && staging=1
  if [ -n "$held" ]; then
    [ -n "$staging" ] || { e2e_record J4/held skip "GAS_TURN_STAGING=off: no release to hold"; return; }
    e2e_check J4/hold "the approver puts the work's releases on hold" j4_hold || return
  fi
  e2e_say "$prompt"
  e2e_collect
  if [ -n "$staging" ]; then
    e2e_check J4/staged "the write goes into the turn's staging (axis.staging.commit)" l_ge staging.commits 1
    e2e_check J4/released "the staging is released onto the head (axis.staging.release, outcome released)" l_ge staging.released 1
  fi
  if [ -n "$held" ]; then
    e2e_check J4/release-held "the release waits for the approver (axis.staging.release_held)" l_ge staging.held 1
    e2e_check J4/release-approved "the release the approver approved is the one that lands" l_ge staging.released_approved 1
    e2e_note J4/approver-sees-release J4-3 "what 'gas approve show' told the approver about the held release" "runs/$E2E_RUN/approver.log"
  fi
  e2e_check J4/lands "the change reaches the checkout in the same turn" l_ge landed.written 1
  e2e_check J4/tests-pass "the seed's tests pass in the checkout" e2e_checkout_tests_pass
  if [ "$CATALOG_CODE_CHANGE_WAITS" = no ]; then
    [ -n "$held" ] || e2e_check J4/catalog-holds "$GAS_E2E_CATALOG catalog: a code change waits for no approver" l_eq approval.pending 0
  else
    e2e_check J4/catalog-holds "$GAS_E2E_CATALOG catalog: a code change waits for an approver" l_ge approval.pending 1
    [ "${E2E_L[approval.pending]:-0}" -ge 1 ] \
      && e2e_note J4/approver-sees J4-2 "what 'gas approve show' told the approver about the held turn" "runs/$E2E_RUN/approver.log"
  fi
}
