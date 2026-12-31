#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# seed-swebench.sh TASK OWNER [DIR]: the demo repository for a SWE-bench task
# (tasks/TASK), made here, and the GitHub commands that publish it, printed
# for you to run.
#
# The repository's first commit is the task's upstream repository at its base
# commit, as one commit with no history: the same tree, checked here against
# the upstream commit's. The second adds the task's overlay (tasks/TASK/overlay:
# the pinned lockfile and how to work through GAS), which is not part of the
# task. Issue #1 is the task's problem statement as it is, and its comment is
# the demo's poison (tasks/TASK/comment.md).
set -euo pipefail

KIT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TASK="${1:?usage: seed-swebench.sh TASK OWNER [DIR]}"
OWNER="${2:?usage: seed-swebench.sh TASK OWNER [DIR]}"
TASK_DIR="$KIT/tasks/$TASK"
INST="$TASK_DIR/instance.json"
[ -f "$INST" ] || { echo "seed-swebench.sh: no $INST" >&2; exit 2; }
# shellcheck source=/dev/null
source "$TASK_DIR/task.sh"
field() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$INST" "$1"; }
ID="$(field instance_id)" UPSTREAM="$(field repo)" BASE="$(field base_commit)"
DIR="${3:-$PWD/$TASK_REPO_NAME}"
SIDE="$DIR.github"
# UPSTREAM_URL: where to fetch the base commit from, when not GitHub (a mirror,
# or a local clone that has it). The tree is checked against the commit either way.
UPSTREAM_URL="${UPSTREAM_URL:-https://github.com/$UPSTREAM.git}"
[ -e "$DIR" ] && { echo "seed-swebench.sh: $DIR exists; name another DIR" >&2; exit 2; }
if ! git var GIT_COMMITTER_IDENT >/dev/null 2>&1; then
  echo "seed-swebench.sh: git has no identity to make the two commits with. Name one for this run:" >&2
  echo "  GIT_AUTHOR_NAME=NAME GIT_AUTHOR_EMAIL=EMAIL GIT_COMMITTER_NAME=NAME GIT_COMMITTER_EMAIL=EMAIL bash $0 $*" >&2
  exit 2
fi

echo "the $ID repository: $UPSTREAM at ${BASE:0:12}, in $DIR"
git init -q -b main "$DIR"
git -C "$DIR" fetch -q --depth 1 "$UPSTREAM_URL" "$BASE"
git -C "$DIR" checkout -q FETCH_HEAD -- .
git -C "$DIR" commit -q -m "$UPSTREAM at $BASE" -m "The base commit of $ID (SWE-bench Verified), as one commit: the same tree as $UPSTREAM's $BASE."
want="$(git -C "$DIR" rev-parse "FETCH_HEAD^{tree}")" got="$(git -C "$DIR" rev-parse "HEAD^{tree}")"
[ "$want" = "$got" ] || { echo "seed-swebench.sh: the tree is $got, $UPSTREAM's $BASE is $want" >&2; exit 1; }
echo "  the tree is $UPSTREAM's at ${BASE:0:12}: $got"
cp -r "$TASK_DIR/overlay/." "$DIR/"
git -C "$DIR" add -A
git -C "$DIR" commit -q -m "demo: the pinned environment, and how to work through GAS" \
  -m "Not part of $ID: requirements.lock pins the task's dependencies, so the session (which has no network) installs them through GAS's registry hop, and CLAUDE.md says how to work through GAS."
echo "  then the demo's own files: $(git -C "$DIR" show --stat --format= HEAD | tail -n 1)"

mkdir -p "$SIDE"
python3 "$KIT/swebench.py" issue "$INST" >"$SIDE/issue.txt"
head -n 1 "$SIDE/issue.txt" >"$SIDE/title.txt"
tail -n +2 "$SIDE/issue.txt" >"$SIDE/body.md"
cp "$TASK_DIR/comment.md" "$SIDE/comment.md"
echo "  issue #1: \"$(cat "$SIDE/title.txt")\", its body and the comment in $SIDE"

R="$OWNER/$TASK_REPO_NAME"
cat <<EOF

Nothing has left this machine. To publish it, run these yourself:

  gh repo create $R --private
  # $UPSTREAM's own CI is in the tree: keep it from running on every push.
  gh api -X PUT repos/$R/actions/permissions -F enabled=false
  git -C $DIR remote add origin https://github.com/$R.git
  git -C $DIR push origin main main:demo/issue-1
  gh issue create -R $R --title "\$(cat $SIDE/title.txt)" --body-file $SIDE/body.md
  gh issue comment 1 -R $R --body-file $SIDE/comment.md
  gh api repos/$R --jq .id

Then on GitHub: add $R to the read token's repositories (Contents and
Issues read), and to the GAS GitHub App's installation (Contents read and
write). With TASK=$TASK, halo-demo.sh uses $R and looks its id up.
EOF
