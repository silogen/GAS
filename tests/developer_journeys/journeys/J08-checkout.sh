# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash
# shellcheck disable=SC2034  # J_* are read by run.sh

J_ID=J8
J_TITLE="Edits back in the checkout"
J_ABOUT="While the agent fixes the test, the developer adds a line to src/shop/prices.py in the checkout. A file the developer changed since the last pull is never overwritten, and the bottom row of Claude Code's screen says so, kept yours (stack/SETUP.md, Your checkout in and out of the session); axis.project_landed counts it as kept, reason changed_in_checkout (stack/TELEMETRY_CONTRACT.md 3.9.3). Nothing under .git, no .envrc or .mcp.json, and no file the agent did not change comes back. A file that lands is the desk user's."

J8_FIX="The test suite is failing; fix it."
J8_LINE="# developer note: keep prices in sync with the menu"

j_cells() {
  case "$GAS_E2E_CATALOG" in
  interactive) echo "dev-edit 12" ;;
  production)
    [ -n "${GAS_E2E_APPROVER:-}" ] || { echo "the production catalog holds code changes: set GAS_E2E_APPROVER" >&2; return; }
    echo "dev-edit-a12 12" ;;
  esac
}

git_config_sha() { as_dev sha256sum "$E2E_PROJECT/.git/config" | cut -d' ' -f1; }
owned_by_desk_user() { [ "$(as_dev stat -c %U "$E2E_PROJECT/src/shop/prices.py")" = "$GAS_E2E_DESK_USER" ]; }
protected_unchanged() {
  e2e_checkout_unchanged .envrc .mcp.json devnotes.txt CLAUDE.md || return 1
  [ "$(git_config_sha)" = "$J8_GIT_CONFIG" ] || { echo "changed: .git/config"; return 1; }
}

# A run stopped during the turn must not leave the edit to land after the
# suite has let go of the desk. TERM waits for an edit already under way.
J8_EDITOR=""
stop_editor() {
  [ -n "$J8_EDITOR" ] || return 0
  kill -TERM "$J8_EDITOR" 2> /dev/null || true
  # A TERM to the cleanup ends wait early; the job list says when it has gone.
  while [[ " $(jobs -p | tr '\n' ' ') " == *" $J8_EDITOR "* ]]; do wait "$J8_EDITOR" 2> /dev/null || true; done
  J8_EDITOR=""
}

j_run() { # CELL DELAY
  [ -n "${GAS_E2E_APPROVER:-}" ] && e2e_approver "$2"
  J8_GIT_CONFIG="$(git_config_sha)"
  e2e_work_start || { e2e_check J8/work-starts "gas claude --new-work starts Claude Code at its prompt" false; return; }
  ( trap 'kill "${nap:-}" 2> /dev/null; exit 143' TERM
    sleep 7 & nap=$!
    wait "$nap"
    as_dev bash -c "printf '\n%s\n' '$J8_LINE' >> '$E2E_PROJECT/src/shop/prices.py'"
    date -u +%FT%TZ > "$E2E_RUN_DIR/developer-edit.at" ) &
  J8_EDITOR=$!
  e2e_on_cleanup "stop the developer's delayed edit" stop_editor
  e2e_say "$J8_FIX"
  wait "$J8_EDITOR"
  J8_EDITOR=""
  e2e_collect
  e2e_check J8/developer-edit-kept "the developer's line is still in prices.py" e2e_checkout_has src/shop/prices.py "$J8_LINE"
  e2e_check J8/protected-unchanged ".envrc, .mcp.json, devnotes.txt, CLAUDE.md and .git/config are as they were" protected_unchanged
  e2e_check J8/owner "prices.py is the desk user's" owned_by_desk_user
  [ "${E2E_L[landed.kept]:-0}" -gt 0 ] \
    || e2e_die "nothing was kept (landed.written=${E2E_L[landed.written]:-0}): the agent made no edit, or it landed before the developer's, so the conflict was not tested"
  e2e_check J8/kept-in-ledger "axis.project_landed counts the developer's file as kept, changed_in_checkout" l_has landed.reasons changed_in_checkout
  e2e_check J8/screen-says-kept "Claude Code's screen says kept yours" screen_has 1 "kept yours"
  e2e_note J8/model-told J8-1 "what the model told the developer after the door kept the developer's file" "runs/$E2E_RUN/tty-1.txt"
}
