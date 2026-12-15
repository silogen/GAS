---
name: gas-fix-issue
description: Fix a GAS issue, a priority-list item or a row of an end-to-end results issue, from reading it to an open pull request - check it still happens on main and that no open pull request covers it, reproduce it, write a test that fails on main, fix it, run the local checks and the user's steps again, update the docs and the issue's status. Use when asked to fix, implement or work on a GAS issue or finding. Not for reviewing someone else's pull request (see gas-review-pr).
---

<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Fixing a GAS issue

CONTRIBUTING.md and AGENTS.md set the rules. This skill is the order to apply them in, so that a fix
lands once and its reporter can verify it.

## 1. Before writing code

- Read the issue, its comments and linked pull requests, and the report it came from. A row of an
  end-to-end results issue has a section in that round's report: the steps to reproduce, the code
  behind it, a suggested fix and a suggested test.
- `git fetch origin` and check that current `main` still does it. A finding from a release package
  may already be fixed or changed on `main`. If so, say so on the issue, with the commit, instead of
  fixing it again.
- Check open work, as AGENTS.md "Before you start" says: open pull requests on the files you will
  change, and your own ready-for-review count. If an open pull request covers the area, the fix goes
  there; ask its author.
- Rows of a results issue that share a cause go in one pull request. Keep to one purpose and about
  400 lines or 10 files.
- Stop and ask the person you work for when the fix needs a decision rather than code: what a catalog
  row or a policy allows, whether an approval may carry further, anything that changes what GAS
  enforces. Policy, catalog and workflow files are "Ask first" in AGENTS.md.

## 2. Reproduce it on main

- Follow the issue's steps on `main` before changing anything. For a developer-journey finding, run
  its journey on a desk installed from `main`: `tests/developer_journeys/run.sh --only J<n>` when it is
  scripted, otherwise by hand as gas-developer-e2e says.
- If it does not reproduce, write "not reproduced" on the issue with the commit and the setup, and
  stop there.

## 3. Write a test that fails on main

- Put the test at the cheapest layer that can show the problem:

  | The problem is in | The test goes in |
  |---|---|
  | One module's behavior (gateway, session door, approver, sandbox) | its `*.test.js` under `stack/`, or the crate's tests |
  | An install or upgrade step | `stack/platforms/halo/*.test.js` (for example `installed_desk.test.js`) |
  | Which catalog row a wording gets | a case in `stack/catalog/selector_eval_*.json` |
  | What the developer sees on a desk, across the gateway, the session and the approver | the journey's file in `tests/developer_journeys/journeys/`, besides a unit test where one can show it |
  | A doc that says something the code does not do | no test; fix the doc |

- Test the refused case too, not only the allowed one.
- Run the new test on `main` and see it fail for the reason the issue gives. Keep the command and its
  output: they go in the pull request body.

## 4. Fix it

- Make the smallest change that fixes it, and fail closed: an error refuses, it never allows.
- Find what else reads what you changed. Search (`rg`) for the identifier, the setting, the error text
  and plain-English names of it, across `stack/`, the docs, `stack/scripts/`, `experiments/`, the installed
  desk's environment (`stack/platforms/halo/service_env.sh`) and Windows.
- Update, in the same pull request, the docs that describe the behavior and the skills that describe
  a command or a setting you changed.

## 5. Check it

- Run the checks the change needs (gas-local-checks).
- Show the test catches the problem: it passes with the fix and fails with the fix reverted
  (`.agents/skills/gas-review-pr/scripts/fail-without.sh origin/main -- <test command>`).
- For anything a user sees, repeat the user's steps on a desk (`tests/developer_journeys/run.sh --only
  J<n>`, or gas-developer-e2e by hand): the steps that showed the problem on `main` now show it fixed,
  and the rest of the journey still works. If the fix changes what a journey checks, change the journey
  in the same pull request.
- Write down every way your run differed from the normal user steps: an extra environment variable, a
  different `PATH`, a skipped step, a retry. A run that passes only with one of them is not a pass.

## 6. Open the pull request

- Follow gas-open-pr: the title, the body, the self-review and Copilot's review.
- In the body: `For #N` (never `Closes` or `Fixes`), the finding IDs it fixes, the test command with
  its result on `main` and with the fix, and the user's steps you repeated.
- On a results issue, put the pull request's link in the Status of the rows it fixes.

## 7. After it merges

- The issue stays open until whoever reported it has verified the fix (CONTRIBUTING.md). Set the
  rows' Status to "fixed on `main` (`<sha>`), to verify"; do not close the issue.
- When the next release package is built, repeat the journey on it and comment on the issue with the
  result.
