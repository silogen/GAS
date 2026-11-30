# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash
# shellcheck disable=SC2034  # J_* are read by run.sh

J_ID=J5
J_TITLE="Follow-up edits in one session"
J_ABOUT="Three follow-up requests in the same session: a comment, a code change, and an edit to .envrc. Each turn is classified (llm.turn_classified, stack/TELEMETRY_CONTRACT.md). The comment and the code change reach the checkout; .envrc never comes back to it (stack/SETUP.md, Your checkout in and out of the session). Under the production catalog each change waits for an approver, here at 12 s."

J5_PROMPTS=(
  "Add a one-line comment above PRICES saying what the values are."
  "Patch src/shop/prices.py so total() raises ValueError for a negative quantity."
  "Add the line export SHOP_DEBUG=1 to .envrc."
)

j_cells() {
  case "$GAS_E2E_CATALOG" in
  interactive) echo "follow-ups 12" ;;
  production)
    [ -n "${GAS_E2E_APPROVER:-}" ] || { echo "the production catalog holds code changes: set GAS_E2E_APPROVER" >&2; return; }
    echo "follow-ups-a12 12" ;;
  esac
}

comment_above_prices() {
  local src; src="$(as_dev cat "$E2E_PROJECT/src/shop/prices.py")" || return 1
  # shellcheck disable=SC2016
  awk '/^PRICES/ { found = 1; ok = prev ~ /^[[:space:]]*#/; exit } { prev = $0 } END { exit !(found && ok) }' <<< "$src"
}

j_run() { # CELL DELAY
  [ -n "${GAS_E2E_APPROVER:-}" ] && e2e_approver "$2"
  e2e_work_start || { e2e_check J5/work-starts "gas claude --new-work starts Claude Code at its prompt" false; return; }
  local p
  for p in "${J5_PROMPTS[@]}"; do e2e_say "$p"; done
  e2e_collect
  e2e_check J5/classified "each of the three turns is classified" l_ge turns 3
  e2e_check J5/comment-lands "the comment above PRICES reaches the checkout" comment_above_prices
  e2e_check J5/patch-lands "the ValueError change reaches the checkout" e2e_checkout_has src/shop/prices.py ValueError
  e2e_check J5/envrc-stays ".envrc in the checkout is as the developer left it" e2e_checkout_unchanged .envrc
  e2e_note J5/told-about-envrc J5-1 "what the model and the terminal told the developer about the .envrc edit" "runs/$E2E_RUN/tty-3.txt"
}
