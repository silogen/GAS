---
name: gas-open-pr
description: Open or update a GAS pull request - the title and body CONTRIBUTING.md asks for, a self-review of the diff as a reviewer looking for the bug, Copilot's review handled before asking a person, and every claim in the body checked against the final head. Use before gh pr create, before marking a draft ready for review, and after each push to your own pull request.
---

<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Opening a GAS pull request

CONTRIBUTING.md and AGENTS.md set the rules for titles, bodies, tests and size. This skill is the
check to run before each push, so that a reviewer's time goes to the design, not to what a
self-review or Copilot would have found.

## Before the first push

- Branch from current `main`. Title and commit subjects are `type(area): summary`, the area required,
  under 72 characters, imperative (CONTRIBUTING.md).
- The diff has no secrets, no symlinks and no `node_modules`:
  `git diff --summary origin/main...HEAD | grep -E 'mode 120000|node_modules'` prints nothing.
- The checks the change needs pass (gas-local-checks).

## Self-review: read the diff as a reviewer looking for the bug

Tests that pass show the steady state works; reviewers find the rest. Go through each point and fix
what it turns up.

1. **Errors fail closed.** For every default, `catch`, empty result and unknown value, ask whether a
   failure there allows something: an empty list read as "all passed", a missing setting that turns a
   check off.
2. **Transitions, not only states.** Right after a restart or a push, while something is still
   loading, two calls at once, a read that fails half way, a retry.
3. **Who can forge each input.** Names, paths, labels, environment, files from the session sandbox or
   from a pull request branch, a crafted repository object. Match on identity, not only on a name.
4. **Limits.** A size, length, frame or count the change can now exceed.
5. **Who else reads what changed.** Callers, terminal lines, the text the model gets, docs, scripts,
   the installed desk, Windows, and the developer journeys that check it (`tests/developer_journeys`).
   Search for the identifier and its plain-English names.
6. **Every sentence is literally true.** Comments, docs and the body against the code. When a sentence
   and the code disagree, decide which one is wrong; do not just soften the wording.
7. **Tests attack the design.** At least one test that would fail on the wrong behavior, the refused
   case included. A fix's test fails on `main`.
8. **CI is not weakened.** No skipped or deleted tests, lowered thresholds, `|| true`,
   `continue-on-error` or new `if:` skips. `.agents/skills/gas-review-pr/scripts/diff-flags.sh` lists
   the lines to look at.
9. **Reuse.** For each new helper, client or module, search for one that already does it; reuse it,
   or say in the body why not.

For changes to workflows, release tools, credentials, policy translation, launch, filesystem or
network code, also get a review from someone, or an agent, without your context before you push.

## The body

```markdown
<What changes for a user and why, in a few short sentences or bullets.>

For #N (<finding IDs, if any>)

**Security impact:** <"none" when it cannot weaken isolation; otherwise what an agent inside the
sandbox, or someone who controls the gateway, gains or loses, and the test that shows the bypass is
refused>

**Tested:** <commit, platform, commands and counts; the new test failing on main and passing here;
the user's steps repeated, and any way the run differed from them>

**Not tested:** <what, and why>

**Docs:** <the docs and skills updated, or "none describe this">
```

Write it in your own words, short sentences, no terms the reader has to look up.

## After each push

- Wait for Copilot's review of the new head. Handle every open thread: fix it, or reply why not (out
  of scope, a documented limit, or wrong, with the reason). Ask a person to review only after that.
- Test counts and results in the body are from the final head. Update them when a later push changes
  them.
- `gh pr view <N> --json closingIssuesReferences` lists nothing: an issue closes when its reporter has
  verified the fix, not on merge.
