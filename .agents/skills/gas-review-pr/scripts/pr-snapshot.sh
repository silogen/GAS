#!/usr/bin/env bash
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
gh api graphql -f query='query($o:String!,$r:String!,$n:Int!){repository(owner:$o,name:$r){pullRequest(number:$n){reviewThreads(first:100){nodes{isResolved isOutdated path line comments(first:20){nodes{author{login} createdAt body}}}}}}}' \
  -F o="$owner" -F r="$name" -F n="$n" \
  --jq '.data.repository.pullRequest.reviewThreads.nodes[] | select(.isResolved|not)
        | "- \(.path):\(.line // "?")\(if .isOutdated then " (outdated)" else "" end)\n"
          + ([.comments.nodes[] | "    [\(.author.login) \(.createdAt[0:16])] \(.body|gsub("\n";" ")|.[0:220])"] | join("\n"))' | or_none

echo; echo "## last comments"
gh api "repos/$repo/issues/$n/comments" --paginate --jq '.[] | "\(.created_at[0:16]) \(.user.login): \(.body|gsub("\n";" ")|.[0:200])"' | tail -5 | or_none

echo; echo "## checks that did not pass"
{ gh pr checks "$n" -R "$repo" --json name,state,link \
    --jq '.[] | select(.state != "SUCCESS" and .state != "SKIPPED") | "\(.state)\t\(.name)\t\(.link)"' 2>/dev/null || true; } |
while IFS=$'\t' read -r state check link; do
  job="$(sed -nE 's#.*/job/([0-9]+).*#\1#p' <<<"$link")"
  step=""
  if [ -n "$job" ] && [ "$state" = FAILURE ]; then
    step="$(gh api "repos/$repo/actions/jobs/$job" --jq '[.steps[] | select(.conclusion == "failure") | .name] | first // ""' 2>/dev/null || true)"
    case "$step" in
      "Set up job"|"Run actions/checkout"*|*checkout*|"") step="$step  <- runner or checkout, likely infra: re-run" ;;
    esac
  fi
  echo "$state  $check${step:+  (failed step: $step)}"
done | or_none
