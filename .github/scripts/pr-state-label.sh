#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Maintain exactly one pr/* state label per open pull request, derived from
# GitHub's own view of the pull request rather than from anything we track.
#
#   pr-state-label.sh 10 8     # named pull requests
#   pr-state-label.sh --all    # every open pull request
#
# Needs GH_TOKEN with pull-requests:write and GH_REPO set to owner/name.
# DRY_RUN=1 prints the decisions without writing any labels.
#
# Deliberately portable to bash 3.2 (no associative arrays, no mapfile) so it
# can be run by hand on macOS as well as on the runner.

set -euo pipefail

: "${GH_REPO:?GH_REPO required, e.g. silogen/GAS}"

OWNER="${GH_REPO%%/*}"
NAME="${GH_REPO##*/}"

# This workflow posts its own check run, which is still in progress while we
# are reading the rollup. Counting it would make pr/merge-ready unreachable,
# so checks belonging to it are filtered out below.
SELF_WORKFLOW="${SELF_WORKFLOW:-PR state label}"

# name, colour, description. Mutually exclusive: a pull request carries exactly
# one of these, or none at all while it is a draft.
LABEL_SPECS='
pr/needs-rebase b60205 Conflicts with the base branch
pr/needs-author d93f0b Changes requested; waiting on the author
pr/needs-review fbca04 Waiting on a reviewer
pr/merge-ready 0e8a16 Approved, checks green, no conflicts
pr/stacked c5def5 Approved and green, but based on another pull request; waits for it
pr/blocked 6a737d Approved but checks are failing or still running
'

QUERY='
query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      isDraft
      baseRefName
      baseRepository { defaultBranchRef { name } }
      mergeable
      mergeStateStatus
      reviewDecision
      latestOpinionatedReviews(first: 100, writersOnly: true) { nodes { state } }
      labels(first: 100) { nodes { name } }
      commits(last: 1) { nodes { commit { statusCheckRollup {
        contexts(first: 100) { nodes {
          __typename
          ... on CheckRun { name databaseId conclusion status checkSuite { app { databaseId } workflowRun { workflow { databaseId name } } } }
          ... on StatusContext { context state }
        } }
      } } } }
    }
  }
}'

# Reduce the check rollup to one of NONE / FAILURE / PENDING / SUCCESS, then
# emit the pull request as six tab-separated fields.
#
# The rollup keeps every run of a check on the head commit: a run cancelled
# because a newer one started (CI's cancel-in-progress) or re-run stays there
# beside the run that replaced it. Only the newest run of each check counts,
# as `gh pr checks` lists them, or one cancelled run would keep pr/blocked on
# a pull request until its next push. A check is its app, its workflow's id
# and its name: workflow names need not be unique, and another app may
# publish a check of the same name.
#
# `main`'s ruleset asks for an approval through required reviewers, not a
# review count, and for such a branch GitHub leaves reviewDecision null unless
# changes are requested. The latest reviews of writers stand in for it then.
# Not every writer is a required reviewer, and the token cannot read team
# membership, so with every check green an approval counts only if GitHub
# does not report the merge as blocked. While a check fails or runs, it may be
# what blocks the merge, and the approval stands.
REDUCE='
  def checks:
    [ (.commits.nodes[0].commit.statusCheckRollup.contexts.nodes // [])[]
      | select((.checkSuite.workflowRun.workflow.name // "") != $self) ]
    | group_by(if .__typename == "CheckRun"
               then ["check", .checkSuite.app.databaseId // 0,
                     .checkSuite.workflowRun.workflow.databaseId // 0, .name]
               else ["status", .context] end)
    | map(max_by(.databaseId // 0))
    | if length == 0 then "NONE"
      elif any(.[]; (.conclusion // .state // "")
                    | IN("FAILURE", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED",
                         "ERROR", "STARTUP_FAILURE")) then "FAILURE"
      elif any(.[]; (.__typename == "CheckRun" and .status != "COMPLETED")
                    or ((.state // "") | IN("PENDING", "EXPECTED"))) then "PENDING"
      else "SUCCESS" end;
  def review:
    .reviewDecision // ([.latestOpinionatedReviews.nodes[]?.state] as $s
      | if any($s[]; . == "CHANGES_REQUESTED") then "CHANGES_REQUESTED"
        elif any($s[]; . == "APPROVED")
             and (.mergeStateStatus != "BLOCKED" or checks != "SUCCESS")
        then "APPROVED"
        else "NONE" end);
  [ (if .isDraft then "draft" else "ready" end),
    .mergeable,
    review,
    checks,
    (if .baseRefName == .baseRepository.defaultBranchRef.name then "default" else "stacked" end),
    ([.labels.nodes[].name | select(startswith("pr/"))] | join(",")) ]
  | @tsv'

ensure_labels() {
  local name colour description
  while read -r name colour description; do
    if [ -n "$name" ]; then
      gh label create "$name" --repo "$GH_REPO" --color "$colour" \
        --description "$description" >/dev/null 2>&1 || true
    fi
  done <<EOF
$LABEL_SPECS
EOF
}

query_pr() {
  gh api graphql -f query="$QUERY" \
      -F owner="$OWNER" -F name="$NAME" -F number="$1" \
      --jq '.data.repository.pullRequest' \
    | jq -r --arg self "$SELF_WORKFLOW" "$REDUCE"
}

# `mergeable` is computed asynchronously, so a read taken straight after a push
# answers UNKNOWN. Back off briefly rather than mislabel the pull request.
read_pr() {
  local line attempt
  for attempt in 1 2 3 4 5; do
    line=$(query_pr "$1")
    if [ "$(printf '%s' "$line" | cut -f2)" != UNKNOWN ]; then
      break
    fi
    sleep $((attempt * 3))
  done
  # Newline-terminated: an unterminated line makes the caller's `read` return
  # non-zero even though it populated the fields, which `set -e` would kill.
  printf '%s\n' "$line"
}

# "No conflicts" and the checks are against the pull request's own base. On a
# pull request stacked on another one's branch, merging puts nothing on the
# default branch, so it waits as pr/stacked, not pr/merge-ready.
decide() {
  local mergeable=$1 review=$2 checks=$3 base=$4
  if [ "$mergeable" = CONFLICTING ]; then
    echo pr/needs-rebase
  elif [ "$review" = CHANGES_REQUESTED ]; then
    echo pr/needs-author
  elif [ "$review" != APPROVED ]; then
    echo pr/needs-review
  elif [ "$checks" != SUCCESS ] && [ "$checks" != NONE ]; then
    echo pr/blocked
  elif [ "$base" = stacked ]; then
    echo pr/stacked
  else
    echo pr/merge-ready
  fi
}

apply() {
  local pr=$1 want=$2 current=$3
  local name
  local -a have=() drop=() args=()

  IFS=',' read -r -a have <<<"$current"
  for name in ${have[@]+"${have[@]}"}; do
    if [ -n "$name" ] && [ "$name" != "$want" ]; then
      drop+=("$name")
    fi
  done

  if [ -n "$want" ] && [[ ",$current," != *",$want,"* ]]; then
    args+=(--add-label "$want")
  fi
  if [ ${#drop[@]} -gt 0 ]; then
    args+=(--remove-label "$(IFS=,; printf '%s' "${drop[*]}")")
  fi

  if [ ${#args[@]} -eq 0 ]; then
    echo "    unchanged"
  elif [ -n "${DRY_RUN:-}" ]; then
    echo "    would run: gh pr edit $pr ${args[*]}"
  else
    gh pr edit "$pr" --repo "$GH_REPO" "${args[@]}" >/dev/null
    echo "    applied: ${args[*]}"
  fi
}

main() {
  local number pr draft mergeable review checks base current want
  local -a prs=()

  if [ "${1:-}" = --all ]; then
    while read -r number; do
      if [ -n "$number" ]; then
        prs+=("$number")
      fi
    done < <(gh pr list --repo "$GH_REPO" --state open --limit 200 \
      --json number --jq '.[].number')
  else
    prs=("$@")
  fi

  if [ ${#prs[@]} -eq 0 ]; then
    echo "no open pull requests"
    return
  fi

  if [ -z "${DRY_RUN:-}" ]; then
    ensure_labels
  fi

  for pr in "${prs[@]}"; do
    IFS=$'\t' read -r draft mergeable review checks base current < <(read_pr "$pr")
    if [ "$draft" = draft ]; then
      want=""
    else
      want=$(decide "$mergeable" "$review" "$checks" "$base")
    fi
    printf '#%s %s mergeable=%s review=%s checks=%s base=%s had=[%s] -> %s\n' \
      "$pr" "$draft" "$mergeable" "$review" "$checks" "$base" "$current" "${want:-none}"
    apply "$pr" "$want" "$current"
  done
}

main "$@"
