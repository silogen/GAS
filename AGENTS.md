<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# AGENTS.md

Instructions for AI coding agents working in this repository. Everything in [CONTRIBUTING.md](CONTRIBUTING.md) applies to you too; this file covers what agents most often get wrong here.

GAS governs what AI agents may do on a developer's machine. It is security software: a change that quietly weakens enforcement is worse than a change that fails.

## Before you start

- Check what is already open on each file you will change:
  `gh pr list --state open --limit 100 --json number,files --jq '[.[] | select(any(.files[]; .path == "<path>")) | .number]'`. If an open pull request touches it, tell the person you work for before writing code.
- Check how many ready-for-review pull requests they have open:
  `gh pr list --state open --author @me --search "draft:false"`. At 5 or more, stop and say so. Suggest landing or reviewing one of them instead of starting something new.
- A follow-up to an open pull request goes into that pull request, not a new one.

## Keep it small

- One purpose per pull request. If the change grows past about 400 lines or 10 files, stop and propose how to split it.
- Do not stack more than 2 pull requests. When a base merges, retarget the next one to `main`.
- Do not open a draft you will not come back to within 3 working days. Put the idea in an issue instead.

## Fail closed

- If GAS cannot enforce a control exactly, refuse the action and say why. Never turn an enforcement error into a warning, a skip or a permissive default.
- If you cannot tell whether something is enforced, treat it as not enforced and say so.

## Tests

- Add or update tests for every behavior change, including the refused case, not only the allowed one.
- Never loosen an assertion, delete a test or skip it to make it pass. Fix the code or the setup, or stop and explain the failure.
- A skipped test is not a passing test. Say what skipped and why.

## Pull requests

- Title `type(area): summary`, as in CONTRIBUTING.md (`fix(gateway): …`, `feat(installer): …`); the area is required. Write commit subjects the same way. Body with what and why, `**Security impact:**`, what you tested and on which platform, and what you did not test.
- Link issues with `For #N` or `Part of #N`, never `Closes` or `Fixes`.
- Update the docs that describe the behavior you changed in the same pull request.
- Write the description in your own words. Do not paste agent transcripts.

## Skills

- `.agents/skills/` holds the skills for working on GAS: `gas-fix-issue` (from an issue or an end-to-end finding to a pull request), `gas-open-pr` (the title, the body and a self-review before each push), `gas-review-pr` (reviewing someone else's pull request), `gas-local-checks` (what CI runs, run locally) and `gas-developer-e2e` (the developer journey, by hand, on a KVM host). Cursor loads them from there; `.claude/skills` links to the same folder for Claude Code. On Windows, git checks the link out as a plain file unless `core.symlinks` is on.
- They are not GAS's skill set, the one an agent in a session gets (`GAS_SKILLS_DIR`, see `stack/README.md`).
- When a change alters what a skill describes (a command, a setting, a port, a script), update the skill in the same pull request.
- `tests/developer_journeys/` scripts the developer journeys against an installed desk; its journey files are the checks, and `gas-developer-e2e` points to them. When a change alters what a journey checks (a prompt's outcome, a refusal, a ledger field, a doc it cites), update the journey in the same pull request (its README says when an entry in `known-failures.yaml` goes).

## Boundaries

**Ask first**
- Adding a dependency.
- Changing policy or catalog files, or workflows under `.github/`.

**Never**
- Commit secrets, tokens or credentials.
- Describe how to exploit a vulnerability in an issue, pull request or commit message.
