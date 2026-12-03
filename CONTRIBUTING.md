<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Contributing to GAS

We follow Google's [Engineering Practices](https://google.github.io/eng-practices/) for code review, with "pull request" for "CL":

- Authors: [The CL author's guide](https://google.github.io/eng-practices/review/developer/): small changes, good descriptions, handling review comments.
- Reviewers: [How to do a code review](https://google.github.io/eng-practices/review/reviewer/): what to look for, and [speed](https://google.github.io/eng-practices/review/reviewer/speed.html): respond within one working day.

This file adds what is specific to GAS. Where the two differ, this file wins. Agents also follow [AGENTS.md](AGENTS.md).

## Finish before you start

A change counts when it is merged, and every open pull request costs the others a rebase. Land or review what is open before opening something new.

- At most 5 ready-for-review pull requests per person.
- A draft with no push for 3 working days is marked ready, or closed with the idea kept in an issue.
- Stacks are at most 2 deep. When a base merges, retarget the next pull request to `main` the same day.
- A follow-up to an open pull request goes into that pull request, not a new one.

Many pull requests opened before these rules do not meet them yet. Merge those first, before opening new ones; the limits apply to new pull requests.

## Pull requests

- Every pull request points to tracked work: an existing issue or an item on the team's priority list (`For #N`, `Part of #N`). Work that is tracked nowhere gets an issue first. Typo, doc, build and flaky-test fixes need none.
- Title in the commit format below: `type(area): summary`.
- The description says what changed and why, has a `**Security impact:**` line ("none" when it cannot weaken isolation), and says what was tested, on which platform, and what was not.
- Do not use `Closes` or `Fixes`: an issue closes once whoever reported it has verified the fix.
- Update the docs that describe the behavior you changed in the same pull request.
- Never loosen an assertion, delete a test or skip it to make it pass.
- Use agents freely, but understand your change and describe it in your own words.

## Commit messages and titles

Pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/), and commit subjects should too:

```
<type>(<area>): <short summary>

<body>
```

- Types: `feat`, `fix`, `perf`, `docs`, `refactor`, `test`, `chore`, `ci`.
- The area is required: the part of GAS the change is in, as in the history (`gateway`, `approver`, `installer`, `windows`, `threat-model`).
- Keep the subject under 72 characters, in the imperative mood ("add", not "added" or "adds").
- The body says why the change is needed and what behavior changes.
- The title must follow it. Commits should follow it too, since pull requests land as merge commits and each commit reaches `main` as written; a commit like "minor changes" is better squashed into the one it fixes. Nothing checks commit subjects, so this is a request, not a reason to hold a merge.

Examples, from pull requests that used the old `area: summary` titles:

```
fix(gateway): say why a turn was narrowed to ReadOnly
feat(gas): add --project DIR to gas claude
docs(threat-model): note that a delegate sub-agent inherits taint
test(delegate): make npm test pass on a slow host
```

Pull requests opened before this keep their titles.

## Reviews and merging

- Any member of the `gas_team` GitHub team can approve. If a pull request has no review after one working day, ask another member rather than waiting.
- An approval stays valid after a rebase; do not re-request it unless the change itself changed.
- The author merges their own pull request once it is approved.

## Further reading

- DORA: [Working in small batches](https://dora.dev/capabilities/working-in-small-batches/), including its notes on AI-generated changes
- Atlassian: [WIP limits](https://www.atlassian.com/agile/kanban/wip-limits)
