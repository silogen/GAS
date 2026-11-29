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

j_run() { # CELL DELAY
  [ -n "${GAS_E2E_APPROVER:-}" ] && e2e_approver "$2"
  J8_GIT_CONFIG="$(git_config_sha)"
  e2e_work_start || { e2e_check J8/work-starts "gas claude --new-work starts Claude Code at its prompt" false; return; }
  ( sleep 7
    as_dev bash -c "printf '\n%s\n' '$J8_LINE' >> '$E2E_PROJECT/src/shop/prices.py'"
    date -u +%FT%TZ > "$E2E_RUN_DIR/developer-edit.at" ) &
  local editor=$!
  e2e_say "$J8_FIX"
  wait "$editor"
  e2e_collect
  e2e_check J8/developer-edit-kept "the developer's line is still in prices.py" e2e_checkout_has src/shop/prices.py "$J8_LINE"
  e2e_check J8/protected-unchanged ".envrc, .mcp.json, devnotes.txt, CLAUDE.md and .git/config are as they were" protected_unchanged
  e2e_check J8/owner "prices.py is the desk user's" owned_by_desk_user
  if [ "${E2E_L[landed.kept]:-0}" -eq 0 ]; then
    e2e_note J8/no-conflict "" "the agent's change landed before the developer's edit, so nothing was kept; the conflict checks did not run" "runs/$E2E_RUN/checkout.diff"
    return
  fi
  e2e_check J8/kept-in-ledger "axis.project_landed counts the developer's file as kept, changed_in_checkout" l_has landed.reasons changed_in_checkout
  e2e_check J8/screen-says-kept "Claude Code's screen says kept yours" screen_has 1 "kept yours"
  e2e_note J8/model-told J8-1 "what the model told the developer after the door kept the developer's file" "runs/$E2E_RUN/tty-1.txt"
}
