#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# pr-snapshot.sh N [OWNER/REPO]: one read-only view of a pull request for a
# review round: state, commits, reviews (and whether mine is on the head),
# unresolved threads, recent comments, and failing checks with the step that
# failed, so an infrastructure failure (checkout, runner set-up) reads apart
# from a real one. Posts nothing.
set -euo pipefail
n="${1:?usage: pr-snapshot.sh N [OWNER/REPO]}"
repo="${2:-${GAS_REPO_SLUG:-silogen/GAS}}"
command -v gh >/dev/null || { echo "pr-snapshot: gh not on PATH" >&2; exit 2; }
me="$(gh api user --jq .login)"

echo "## #$n ($repo)"
gh pr view "$n" -R "$repo" --json title,author,state,isDraft,baseRefName,headRefName,headRefOid,mergeable,mergeStateStatus,additions,deletions,changedFiles,mergedAt,mergedBy,closingIssuesReferences \
  --jq '"\(.title)\nby \(.author.login) | \(.state)\(if .isDraft then " draft" else "" end) | \(.headRefName) -> \(.baseRefName) | head \(.headRefOid[0:8]) | \(.mergeable)/\(.mergeStateStatus) | +\(.additions)/-\(.deletions) in \(.changedFiles) files" + (if .mergedAt then "\nMERGED \(.mergedAt) by \(.mergedBy.login)" else "" end) + (if (.closingIssuesReferences|length)>0 then "\ncloses on merge: " + ([.closingIssuesReferences[].number|tostring]|join(", ")) else "" end)'
head="$(gh pr view "$n" -R "$repo" --json headRefOid --jq .headRefOid)"

echo; echo "## commits (newest last)"
gh api "repos/$repo/pulls/$n/commits" --paginate --jq '.[] | "\(.sha[0:8]) \(.commit.committer.date[0:16]) \(.commit.message|split("\n")[0])"' | tail -12

or_none(){ local out; out="$(cat)"; if [ -n "$out" ]; then printf '%s\n' "$out"; else echo "(none)"; fi; }
echo; echo "## reviews"
gh api "repos/$repo/pulls/$n/reviews" --paginate \
  --jq '.[] | "\(.submitted_at[0:16]) \(.user.login) \(.state) on \(.commit_id[0:8])\(if .commit_id == "'"$head"'" then " (head)" else " (older)" end)"' | or_none
mine="$(gh api "repos/$repo/pulls/$n/reviews" --paginate --jq '[.[] | select(.user.login == "'"$me"'")] | last | .commit_id // ""')"
[ -z "$mine" ] || [ "$mine" = "$head" ] || echo "!! your last review is on ${mine:0:8}, not the head: diff them (git range-diff after a rebase)"

echo; echo "## unresolved threads"
owner="${repo%/*}" name="${repo#*/}"
gh api graphql -f query='query($o:String!,$r:String!,$n:Int!){repository(owner:$o,name:$r){pullRequest(number:$n){reviewThreads(first:100){totalCount pageInfo{hasNextPage} nodes{isResolved isOutdated path line comments(last:20){totalCount nodes{author{login} createdAt body}}}}}}}' \
  -F o="$owner" -F r="$name" -F n="$n" \
  --jq '.data.repository.pullRequest.reviewThreads as $t
        | ($t.nodes[] | select(.isResolved|not)
          | "- \(.path):\(.line // "?")\(if .isOutdated then " (outdated)" else "" end)\n"
            + (if .comments.totalCount > 20 then "    (\(.comments.totalCount - 20) earlier comments not shown)\n" else "" end)
            + ([.comments.nodes[] | "    [\(.author.login) \(.createdAt[0:16])] \(.body|gsub("\n";" ")|.[0:220])"] | join("\n"))),
          (if $t.pageInfo.hasNextPage then "!! only 100 of \($t.totalCount) threads were read; the rest are unchecked: read them on the PR" else empty end)' | or_none

echo; echo "## last comments"
gh api "repos/$repo/issues/$n/comments" --paginate --jq '.[] | "\(.created_at[0:16]) \(.user.login): \(.body|gsub("\n";" ")|.[0:200])"' | tail -5 | or_none

echo; echo "## checks that did not pass"
err="$(mktemp)"; trap 'rm -f "$err"' EXIT
set +e
checks="$(gh pr checks "$n" -R "$repo" --json name,state,link \
  --jq '.[] | select(.state != "SUCCESS" and .state != "SKIPPED") | "\(.state)\t\(.name)\t\(.link)"' 2>"$err")"
rc=$?
set -e
# gh exits 1 when a check failed and 8 while one is pending; anything else, or
# an error message, means the checks were not read.
if { [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ] && [ "$rc" -ne 8 ]; } || { [ -s "$err" ] && ! grep -q 'no checks reported' "$err"; }; then
  echo "!! checks could not be read (gh exit $rc): $(tr '\n' ' ' <"$err" | cut -c1-300)"
else
  while IFS=$'\t' read -r state check link; do
    [ -n "$state" ] || continue
    job="$(sed -nE 's#.*/job/([0-9]+).*#\1#p' <<<"$link")"
    step=""
    if [ "$state" = FAILURE ]; then
      step="$( [ -n "$job" ] && gh api "repos/$repo/actions/jobs/$job" --jq '[.steps[] | select(.conclusion == "failure") | .name] | first // ""' 2>/dev/null || true)"
      case "$step" in
        "") step="unknown (the job's steps were not read): open the log" ;;
        "Set up job"|"Run actions/checkout"*|*checkout*) step="$step  <- runner or checkout, likely infra: re-run" ;;
      esac
    fi
    echo "$state  $check${step:+  (failed step: $step)}"
  done <<<"$checks" | or_none
fi
