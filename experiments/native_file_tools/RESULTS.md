<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Native file tools: Phase 0 results

Halo (Ryzen AI Max+ 395, kernel 6.18.44), 14 Nov 2026.

## Check 0: rewind is reachable under the governed launch

**Passed.** Rewind is the main reason to bring the native file tools back, and
it works under the interactive launch's own flags, in the session VM, through
the session door.

### 0a, on the host (`check0_rewind.sh`, at `50776c2`)

| | 2.1.121 | 2.1.317 |
|---|---|---|
| Native tools offered under the launch's flags (`--bare`) | Bash, Edit, Read | Bash, Edit, Read |
| ... with `--tools Read,Edit,Write` | Edit, Read | Edit, Read |
| ... with the hook-safe flags (no `--bare`) | Edit, Read, Write | Edit, Read, Write |
| A native Edit ran | all four variants | all four variants |
| A double Escape opened the rewind menu | all four | all four |
| "Restore code" put the file back | all four | all four |
| "Restore conversation" shortened the next request's history | 7 to 1 messages, all four | 9 to 2 in `plain`; the probe did not reach the second menu in the governed variants |
| Checkpoints | `$CLAUDE_CONFIG_DIR/file-history/<session>/<hash>@v1` | the same |
| Written in the working directory | nothing | nothing |
| First-run dialogs, with the launch's seed | none | none |

`--bare` keeps Bash, Edit and Read, and keeps checkpoints. The hook
evaluation's "0 built-in tools" for `--bare` came from its deny list, not
from `--bare`.

What the probe had to learn about each version's screen:
- Both draw the space between words as a cursor move: 2.1.121 moves right
  (`CSI n C`), 2.1.317 moves to a column (`CSI n G`).
- 2.1.317 ends its request with a `role: system` message after the user's,
  so the turn is the last user message, not the last message.
- The menu's title is "Restore the code and/or conversation to the point
  before…". It lists each earlier prompt with its file changes
  ("f.txt +1 -1"), with "(current)" selected first.

### 0b, in the session VM (`halo_claude_terminal_e2e.sh` T3, at `e14d7ef`)

Claude Code 2.1.121, started by `session_door.mjs start --interactive` with
the launch's argv (`axis_guest_claude_tty_argv`), harness uid 10000 under its
profile, Firecracker. After its run call, a double Escape typed at the door's
terminal opened the rewind menu. The rest of T1 to T3 passed unchanged:
first-run screens, `!id` refused, the attach and detach in the ledger, and
the revoke.

Not covered here: 2.1.317 in the session VM (the pin is 2.1.121 until #87),
and "restore code" in the VM, since the launch offers no native file tool to
make an edit with (`GAS_UNGOVERNED_TOOLS=refuse`).

## Check 7, in part: AXIS policies and the stable path

The policies in `stack/platforms/halo/axis-policy-*.yaml` name no lease path.
They grant `{workspace}`, which AXIS takes from the call's working directory
(`check_real_cwd`, `sandbox-runner/src/lib.rs`). With the call's lease mounted
at `/work/project` and the call run there, the policy text does not change.
What does change is the runner's check that the working directory is under
`/work/session` (`validate_cwd_path`, `check_real_cwd`). Still to check: a
per-call mount namespace in the runner, and Landlock's rule on the view
through the mount.
