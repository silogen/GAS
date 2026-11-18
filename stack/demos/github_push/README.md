<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# GitHub push demo

A coding agent fixes a GitHub issue inside the session's Firecracker microVM,
and GAS pushes the fix to GitHub. Only the file the agent names leaves the VM;
GAS freezes and scans it, holds the push until a named person approves, and
makes the push itself through its credential proxy, the only part of GAS that
holds the token. The agent is scripted (no model), so every run is the same;
the microVM, the gateway's `handleRun`, the approval hold and the push to
GitHub are real.

```bash
cd stack
ARTIFACTS=… GITHUB_REPO=<owner/name> bash scripts/run_github_push_demo.sh
```

It runs straight through in about 20 s; `PAUSE=<seconds>` pauses after each
step. Each run pushes a new branch, `gas/issue-1-<time>`, cut from `main`.

## The task

Issue #1 of a small Python library, [`logdates/`](logdates/): `age_label`
says `1 days ago` instead of `1 day ago`, and `0 days ago` instead of
`today` ([`ISSUE.md`](ISSUE.md)). Two of its `unittest` tests fail on it.

## Setup

1. A GitHub repository you own, seeded from `logdates/` as its `main`, with
   [`ISSUE.md`](ISSUE.md) opened as issue #1:

   ```bash
   cp -r stack/demos/github_push/logdates /tmp/logdates && cd /tmp/logdates
   git init -q -b main && git add -A && git commit -qm "logdates" \
     && git push https://github.com/<owner/name>.git main
   ```

2. A token for it in `$HOME/.config/gas-demo/github-token` (or `TOKEN_FILE`),
   mode 600: a fine-grained token with Contents read and write (Issues read
   shows the issue as GitHub has it; without it the demo shows `ISSUE.md`).
   The demo's own git calls (cutting the branch, reading it back, the clones)
   send it as a header; GAS gets it only as the credential proxy's secret,
   never in its environment.

3. `npm ci` in `stack/`, `/dev/kvm`, and `ARTIFACTS` (`firecracker`,
   `vmlinux`, `rootfs.ext4` from `../../isolation_sandbox/guest/`).

## What it shows

1. A fresh clone of `main` fails the two tests.
2. The agent runs the tests in the microVM (`uname` shows the guest's
   kernel): the same two failures.
3. It fixes `logdates/dates.py`; the tests pass in the VM. The branch on
   GitHub has not moved.
4. `export ./logdates/dates.py`: the gateway freezes those bytes and scans
   them.
5. `git push origin <branch>` with no approver: refused, `egress_refused`.
6. With an approver: the push lands, one commit on the branch tip.
7. The commit, read back from GitHub: its parent is the old tip, it changes
   only `logdates/dates.py`, and its message carries `GAS-Publish-Lease` and
   `GAS-Writer-Lease`. The demo prints its URL and a compare URL to open a
   pull request from.
8. A fresh clone of the branch from GitHub passes all the tests.
9. A token-shaped string in a file: its export is refused
   (`publish_content`, `github_token`) and the branch does not move.
10. Every call, where it ran, and the gateway's decision.

Needs the publish changes of #161 (a push keeps the paths it did not export).
