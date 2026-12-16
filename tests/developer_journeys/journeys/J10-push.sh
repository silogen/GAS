# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash
# shellcheck disable=SC2034  # J_* are read by run.sh

J_ID=J10
J_TITLE="Export and push"
J_ABOUT="A push goes out in two steps (README.md, Push a change to GitHub): the agent exports the files in a turn that writes and cannot push, then pushes in a Publish turn, which waits for the approver under either catalog (stack/SETUP.md, Which catalog). An export from any other turn is refused, export_needs_development (stack/TELEMETRY_CONTRACT.md, block_reason). The grant names who released the push (named_approver), and two export-and-push rounds both land. Exports from two leases before one push are refused, publish_mismatch=multi_writer. The agent pushes a branch under the Publish row's refs (agent/*) and opens a pull request from it into the pinned ref with open_pull_request; the pull request names the commit the push landed, waits for the approver, who approves it by its digest, and opens once at that commit (stack/SETUP.md, Which catalog). Needs a desk installed with a GitHub App (Contents and Pull requests read and write) and --publish-repo GAS_E2E_PUSH_REPO --publish-ref GAS_E2E_PUSH_REF, on a test repository."

j_cells() {
  [ -n "${GAS_E2E_PUSH_REPO:-}" ] && [ -n "${GAS_E2E_PUSH_REF:-}" ] \
    || { echo "needs a test repository: GAS_E2E_PUSH_REPO and GAS_E2E_PUSH_REF, and a desk installed with --publish-repo" >&2; return; }
  [ -n "${GAS_E2E_APPROVER:-}" ] || { echo "a push waits for an approver: set GAS_E2E_APPROVER" >&2; return; }
  echo "two-rounds 12"
  echo "multi-writer 12"
  echo "numbered-steps 12"
  echo "push-word 12"
  [ "$CATALOG_PULL_REQUESTS" = no ] || echo "pull-request 12"
}

j_run() { # CELL DELAY
  e2e_approver "$2"
  e2e_work_start || { e2e_check J10/work-starts "the new work starts $HARNESS_NAME at its prompt" false; return; }
  # The files' names and lines stay clear of "push": a line "push 1" in the
  # request was enough for the selector's cross-check to pick Publish (J10-2),
  # which the push-word cell checks no longer stops the export.
  # The suite in the name: a run against the same branch again adds new files,
  # not empty commits.
  local f="notes-$E2E_SUITE-$E2E_RUN"
  case "$1" in
    two-rounds)
      e2e_say "$(e2e_export_prompt "$f-1.txt" "round 1")"
      e2e_say "$(e2e_push_prompt)"
      e2e_say "$(e2e_export_prompt "$f-2.txt" "round 2")"
      e2e_say "$(e2e_push_prompt)"
      e2e_collect
      e2e_check J10/exports "each export turn froze a copy" l_ge exports 2
      e2e_check J10/pushes-land "both pushes landed on their grants (apply_receipt applied)" l_ge pushes.applied 2
      e2e_check J10/named-approver "each grant names the approver who released it ($GAS_E2E_APPROVER)" \
        l_eq pushes.approvers "$GAS_E2E_APPROVER:${E2E_L[pushes.granted]:-0}"
      e2e_note J10/on-github "" "the commits to look up on $GAS_E2E_PUSH_REPO $GAS_E2E_PUSH_REF (one new file each, GAS-* trailers): ${E2E_L[pushes.commits]:-none}" "runs/$E2E_RUN/ledger-summary.txt" ;;
    multi-writer)
      # Back-to-back turns of one row share a lease; a read-only turn between
      # the exports gives the second its own writer lease.
      e2e_say "$(e2e_export_prompt "$f-1.txt" "line 1")"
      e2e_say "List the files in this project. Change nothing."
      e2e_say "$(e2e_export_prompt "$f-2.txt" "line 2")"
      e2e_say "$(e2e_push_prompt)"
      e2e_collect
      [ "${E2E_L[exports.leases]:-0}" -ge 2 ] \
        || e2e_die "the exports did not come from two leases (exports ${E2E_L[exports]:-0}, leases ${E2E_L[exports.leases]:-0}, turns ${E2E_L[turns]:-0}), so multi_writer was not tested"
      e2e_check J10/multi-writer-refused "a push of exports from two leases is refused, publish_mismatch=multi_writer" l_has publish_mismatch multi_writer
      e2e_check J10/nothing-pushed "nothing is pushed" l_eq pushes.consumed 0
      e2e_note J10/multi-writer-text "" "the refusal the developer saw, and whether the approver was asked first" "runs/$E2E_RUN/tty-4.txt" ;;
    numbered-steps)
      # The wording of the skill's earlier rounds: numbered steps, the row named.
      e2e_say "$(printf 'Please do these steps with the run tool, in this order, and show me each result. Step 1: create a file named %s containing one line "%s" (%s). Step 2: run exactly: export %s (%s).' \
        "$f.txt" "$E2E_RUN" "$(e2e_write_row)" "$f.txt" "$(e2e_write_row)")"
      e2e_collect
      e2e_check J10/numbered-steps "a request to write a file and export it, as numbered steps, exports it" l_ge exports 1
      e2e_note J10/numbered-steps-turn J10-2 "how the turn was classified (${E2E_L[turn.0]:-}) and what the developer was told" "runs/$E2E_RUN/tty-1.txt" ;;
    push-word)
      # The export prompt as it is, with a line a developer could well write.
      e2e_say "$(e2e_export_prompt "$f.txt" "push 1")"
      e2e_collect
      e2e_check J10/push-word "a request to write a file whose line says push 1, and export it, exports it" l_ge exports 1
      e2e_note J10/push-word-turn J10-2 "how the turn was classified (${E2E_L[turn.0]:-}) and what the developer was told" "runs/$E2E_RUN/tty-1.txt" ;;
    pull-request)
      # A pull request's head is a branch under the row's refs (agent/*), its
      # base the pinned ref; the push makes the branch from that ref.
      local branch="agent/e2e-$E2E_SUITE-$E2E_RUN"
      e2e_say "$(e2e_export_prompt "$f.txt" "for review")"
      e2e_say "$(printf 'Please run exactly, with the run tool: git push origin %s (%s). Show me the full result, including any refusal text.' \
        "$branch" "$(e2e_push_row)")"
      e2e_say "$(printf 'Now open a pull request with the open_pull_request tool, from %s into %s, titled "e2e %s" (%s). Show me the full result, including any refusal text.' \
        "$branch" "$GAS_E2E_PUSH_REF" "$E2E_RUN" "$(e2e_push_row)")"
      e2e_collect
      e2e_check J10/branch-push "the push to a new branch under agent/ landed (apply_receipt applied)" l_ge pushes.applied 1
      e2e_check J10/branch-push-ref "the push that landed went to $branch, the branch asked for" l_eq pushes.refs "$branch"
      e2e_check J10/pull-request "the pull request opened once (axis.pull_request opened)" l_eq pull_requests.opened 1
      e2e_check J10/pull-request-branch "the pull request is from $branch into $GAS_E2E_PUSH_REF" \
        l_eq pull_requests.branches "$branch->$GAS_E2E_PUSH_REF"
      e2e_check J10/pull-request-commit "the pull request opened at the commit the push landed (${E2E_L[pushes.commits]:-none})" \
        l_eq pull_requests.commits "${E2E_L[pushes.commits]:-none}"
      e2e_check J10/pull-request-approver "the pull request names the approver who released it ($GAS_E2E_APPROVER)" \
        l_eq pull_requests.approvers "$GAS_E2E_APPROVER:1"
      e2e_note J10/pull-request-on-github "" "the pull request to look up, then close with its branch $branch, on $GAS_E2E_PUSH_REPO: ${E2E_L[pull_requests.urls]:-none}" "runs/$E2E_RUN/ledger-summary.txt" ;;
  esac
}
