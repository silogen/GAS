---
name: gas-review-pr
description: Review or re-check a silogen/GAS pull request - its state, new commits since the last review, open Copilot and reviewer threads, failing checks, a local merge onto current main with the tests run, proof that new tests fail without the change, and a draft comment. Use when asked to review, re-check or look at a GAS PR, when a PR changed after an approval, or when reading its CI failures or review threads.
compatibility: gh signed in to silogen/GAS, git, bash, Node 22 (npm ci); Linux or WSL.
---

<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Reviewing a GAS pull request

The scripts save the repeated typing; the judgement stays yours. Skip what the PR does not need,
and say what you skipped.

## Scripts (run them; do not read them first)

- `scripts/pr-snapshot.sh N` - state, commits, reviews (warns when your last review is not on the
  head), unresolved threads, last comments, and each failing check with **the step that failed**.
- `scripts/pr-worktree.sh N` (from any GAS clone) - `../rv-N` reset to the PR head and merged onto
  `origin/main`; lists conflicts and leaves the merge in progress. Copies `stack/node_modules`
  from a worktree with the same lock file and Node ABI. Resets only a worktree it made for N.
  A PR that changes `stack/package.json` or its lock file needs `REVIEW_ALLOW_DEPS=1`, after
  reading that diff, since `npm ci` runs the install scripts it adds.
- `scripts/fail-without.sh origin/main -- <test command>` (in the worktree) - reverts the PR's
  non-test files, runs the command, restores. Read the reverted list; use `--only` when a data
  file the tests read was reverted too.
- `scripts/diff-flags.sh [BASE]` (in the worktree) - added lines that can weaken a check
  (`|| true`, `continue-on-error`, `set +e`, new `if:`, skipped or focused tests) and deleted
  tests. Each needs a reason; say the ones that have none.

## What a review covers

- The whole PR: body, every commit, the diff, linked issues, earlier rounds and whether they were
  addressed. Copilot and bot threads are input: say which hold and why.
- Each claim in the body against the code. A rule "in both copies" may have three: search every
  reader of shared vectors or constants (`rg` the file name), including `experiments/`.
- Who else reads what changed: callers, docs (`rg` the identifier and its plain-English names),
  the installed-desk path (`stack/platforms/halo/service_env.sh`, `default_harness`), Windows.
- Fail open or closed on error, a missing dependency, an unknown value. A size or count cap it can
  now exceed. Something the sandbox or a crafted repository object can forge.
- Tests: the repository's `npm test` (not a broad `node --test` glob, which picks up worker
  scripts); the PR's new tests fail with the change reverted; one run at a time, or
  `--test-concurrency=4`, since parallel suites flake on load.
- CI weakened without a reason (what `diff-flags.sh` lists) blocks.
- A change a developer sees on a desk: the journeys it touches (`tests/developer_journeys/run.sh
  --only ...`) on `main` and on the PR, and whether the PR updates the journey whose checks it
  changes.

## Pitfalls seen

- A job's log tail is the post-job cleanup; the failing step is what `pr-snapshot.sh` prints.
  Only a failure in "Set up job" or checkout is infrastructure.
- Check the state right before posting: a PR can merge, or get a force-push, minutes after a
  comment. After a rebase, `git range-diff OLD_BASE..OLD_HEAD NEW_BASE..NEW_HEAD` shows whether
  approved commits changed.
- A Copilot review can land after yours on the same head: re-run the snapshot before reporting.
- Never symlink `node_modules` into a worktree that already has one (it nests a link inside).
- `closingIssuesReferences` (in the snapshot) closes issues on merge; say so before a merge.

## Report (to the person you work for, in their language)

1. One or two plain sentences on what the PR does for a user, no identifiers.
2. Verdict (approve, approve with nits, request changes) and why, in a sentence.
3. Findings by severity: what someone would run into, `file:line`, the fix; mark blockers.
4. What was tested (SHA, the main it merged onto, platform, commands, counts) and what was not.

## Draft comment (English, for them to post)

```
Thanks, <author>, <one genuine sentence on what the PR gets right>.

<Blocking items first, each actionable; then optional ones.>

Tested: `<head>` merged onto `main` `<sha>`, <platform>: <suites and counts>; <fail-without result>.
```

Post, approve, resolve or push nothing without the go of the person you work for.
