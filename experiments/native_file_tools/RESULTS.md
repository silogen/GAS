<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Native file tools: Phase 0 results

Halo (Ryzen AI Max+ 395, kernel 6.18.44), 14 Nov 2026.

## Verdict: go

Every go/no-go check that can run before Phase 1 passed, on Claude Code
2.1.121 and 2.1.317:

| Go/no-go | Check | Result |
|---|---|---|
| Rewind is reachable under the governed launch | 0 | passed on the host, and through the session door in the VM (2.1.121) |
| Rewind can be modelled as a revert | 4 | "Restore code" puts back Claude Code's copy from before its edit, a state the file held earlier |
| The edit check holds over a corpus | 5 | it accepted every Edit and Write Claude Code made, under both flag sets, and refused every planted line |
| The cost is within budget | 6 | every row, in the session VM, with the files cached and no harness running |
| The stable path works | 7 | the AXIS policies name no lease path; a Landlock write rule holds through a bind mount |
| The restore is stable, and the cache holds | 8 | a denied Edit restored in Claude Code's form, the same in every request, accepted with thinking on and off, and the cache's read kept growing |

Carried into Phase 1, because they need the runner's own code or the harness
running:
- the per-call mount namespaces and the view's Landlock rule in the guest
  kernel (check 7);
- the cost with the harness running beside it, and with BLAKE3 (check 6);
- Grep and Glob under the harness profile, which refuses every new process
  (check 1);
- what Claude Code writes on a permission prompt's "don't ask again" (check 3).

What the design took from Phase 0:
- **Launch flags.** Under `staged` the launch uses `--setting-sources ""
  --strict-mcp-config --tools Read,Edit,Write`, not `--bare`, which offers no
  Write.
- **The restore** uses Claude Code's own form of a tool call, which adds
  `replace_all: false` first to an Edit.
- **`native_denied` is never offered to the model.** When it was, the model
  called it instead of retrying.
- **Trailing spaces.** The edit check allows them stripped from
  `new_string`, as Claude Code does outside Markdown.
- **The model's retry after a denial.** It retried its Edit when the error
  said "Make the same call again".

Not this plan's: claude-sonnet-4.6, behind an Anthropic-compatible model
gateway, refuses two things 2.1.317 sends, `output_config.effort` and `role: system` messages. A gateway
in front of 2.1.317 has to translate both (#87, P1-10).

## Phase 1a: the stable path for tool calls (`3fe7ef6`)

A call with `stable_path` runs with its lease at `/work/project`, in a mount
namespace of its own. On Halo, in a session VM on a rootfs built from the
branch:

- **The path:**
  - a call at the stable path ran at `/work/project`, and one without it
    still ran at `/work/session/L1`;
  - a directory in the lease kept its place (`/work/project/src`);
  - a Python traceback named `/work/project/src/main.py`;
  - a file written there was in the lease.
- **Isolation:** two leases each showed their own files at `/work/project`
  over 20 alternating calls. The runner found `/work/project` an empty
  directory of its own file system after every one.
- **AXIS:** it still kept the other lease out, for reads and writes.
- **Edge cases:** a call killed at its timeout left the next one working,
  and the workspace's root was refused.
- **Regressions:** all the Rust tests passed, with the namespace test entering a
  real mount namespace from an unprivileged user namespace. So did the
  1,710-test unit suite, the session bench, and the terminal e2e (T1 to T3,
  rewind step included).

## Phase 1b: the view, for a harness (`f4550d5`)

A helper with `"view_drive": true` attaches a fifth drive, which the guest
finds by its label and mounts at `/work/view`. A harness started with `view`
runs with it at `/work/project` and the leases covered. On Halo, in session
VMs on a rootfs built from the branch, with one helper that has the drive
and one that doesn't (`view_e2e.mjs`, 21 checks):

- **Where it works:** it started at `/work/project` with `TMPDIR` `/tmp`.
  The view was empty at first, with no lease files and no `lost+found`.
- **The view drive:** `/work/project` was the ext4 view drive, mounted
  `nosuid`, `nodev` and `noexec`. The harness wrote there, and what it left
  was there at its next start, detached starts included.
- **The leases:** `/work/session` was an empty read-only tmpfs in its
  namespace, which it could not write. A harness without the view still got
  EACCES there, and found `/work/project` empty and unmounted.
- **Nothing it writes runs:** a copy of itself in the view neither mapped
  executable nor ran.
- **Kept apart from calls:** a tool call at the stable path saw its lease at
  `/work/project`, not the view. Nothing the harness wrote reached the
  lease, and the runner found `/work/project` empty for the next call.
- **Refusals:** a cwd outside `/work/project` was refused, a missing cwd in
  the view failed the start, and the helper without the drive refused a
  start with the view while still starting one without it.
- **Regressions:** all the Rust tests passed, with both namespace tests run
  for real and the view-image test run. So did the 1,710-test unit suite,
  the session bench and `stable_path_e2e` on both helpers, and the terminal
  e2e (T1 to T3), whose terminal start now carries the view's hook.

Not yet covered: a terminal start with the view. The hook is the same one
the waited and detached starts install, and those passed.

## Phase 1c: the view's fill and scan (`ee393b4`)

The runner fills the view from a lease, in place, and at a sync point hashes
every file in it with BLAKE3 against the fill. On Halo (`view_sync_e2e.mjs`,
`view_cost.mjs`):

- **Fill:** the lease's files reached the view, without what GAS never
  syncs, and a second fill wrote nothing. A fill reset the view in place and
  kept `.claude/settings.local.json`. With a link the harness put where a
  directory was, the fill wrote nothing through it and put the directory back.
- **Scan:** every change the harness made was reported, and only those:
  modify, create, delete, a mode-only change (same hash, executable bit
  flipped), and a refused path marked refused. A file put back as it was was
  no change.
- **Irregular entries:** links, a FIFO and both names of a hard link were
  named, never read through. A FIFO did not stall the scan, and a linked
  directory was not walked. A hard link from the harness's home into the
  view failed with EXDEV: the view is its own drive.
- **Two failed checks, both the test's:** AXIS refuses coreutils `ln` in a
  lease (EPERM). The setup expected it to succeed, and the `&&` chain then
  skipped the `.mcp.json` the next check looked for. AXIS does not refuse
  python's `os.symlink` (`session_bench.mjs` plants links that way), so a
  lease can hold a link a tool made; from Phase 1e the e2e plants one so and
  checks the fill and the copy back leave it out.

Cost, on 10,000 files and 200 MB in a VM of 2 vCPUs and 1 GiB (runner's own
times, p95 of 10):

| Step | Alone | Beside a harness holding 400 MiB | Target |
|---|---|---|---|
| Sync point, no change | 46 ms | 71 ms | 150 ms |
| Sync point, 10 changed files | 47 ms | 211 ms | 250 ms |
| Turn switch, the lease identical to the view | 129 ms | 913 ms | 150 ms |
| Turn switch putting back 10 files | 116 ms | 584 ms | 150 ms |

The first fill, writing all 200 MB, took 566 ms. The scan is within budget
either way. The fill read both trees in full, 400 MB, which no longer fits
in the guest's page cache beside the harness. Phase 1d therefore records
each file's hash with the stat it was read under, for each lease and for the
view, and an import records what it writes. A fill reads again only what
changed since; a scan still reads everything.

## Phase 1d: the records and the copy back (`4cfe934`)

Each file's hash is recorded with the stat it was read under, for each lease
and for the view, and trusted only once settled (the racy-file rule); an
import records what it writes. A copy back brings a tool call's changes into
the view. On Halo:

- **Copy back:** a call's changes reached the view and the harness saw them;
  what GAS never syncs was not copied; what was only in the view stayed. A
  scan afterwards saw only the view's own files, a copy back after nothing
  changed copied nothing, a same-size rewrite was copied, and a copy back
  from a lease the view does not hold was refused.
- **Two failed checks, both the test's:** the tool command used `mkdir -p`,
  which AXIS refuses, so `build/out/a.o` never existed in the lease. The copy
  back correctly reported the modify and the delete that did happen.

Cost, on 10,000 files and 200 MB imported from the host (runner's times):

| Step | Alone | Beside a harness holding 400 MiB | Target |
|---|---|---|---|
| Turn switch to a freshly imported, identical lease | 81 ms | 99 ms | 150 ms |
| Turn switch, the lease identical to the view (p95) | 49 ms | 52 ms | 150 ms |
| Sync point, no change (p95) | 53 ms | 144 ms | 150 ms |
| Sync point, 10 changed files (p95) | 53 ms | 56 ms | 250 ms |
| Copy back after a call that changed nothing (p95) | 20 ms | 21 ms | 50 ms |
| Copy back after a call that changed 10 files (p95) | 19 ms | 20 ms | 150 ms |
| Copy back after a call that changed 2,000 files (p95) | 140 ms | 145 ms | 2 s |

Every row is within its target. The turn switch beside the harness fell from
913 ms to 99 ms: a freshly imported lease read 1,338 to 1,495 of its 10,000
files, those written in the import's last 50 ms; an identical one read none.
Importing the lease from the host took 0.7 to 1 s, which is today's cost of
every turn and not this design's. The sync point with no change beside the
harness had one slow run (p50 44 ms, p95 144 ms).

## Phase 1e: the apply step (`a6cb454`)

What the harness changed in the view, as a scan saw it, is written into the
lease by `axis-channel apply`, as the tool user under the lease's AXIS
policy, each file checked first against the lease file it was based on. On
Halo (`view_apply_e2e.mjs`):

- **AXIS allows it:** the apply ran under the guest's real AXIS seccomp
  allowlist. A modify, a create in a new directory and a delete reached the
  lease, owned by uid 10001; the baseline file did not. The next scan found
  nothing, and a copy back after a call that changed nothing copied nothing.
- **What was hashed is what is applied:** a write the harness made after the
  scan was not in the apply and appeared at the next scan.
- **Conflicts:** a lease file a call changed since the view's copy was not
  applied, and the view's copy was reset to the lease's. A link in the lease
  where the view had a directory was a conflict (`found: symlink`) and
  nothing was written through it.
- **Refusals:** an apply of a scan that is not the last, and an entry the
  scan saw otherwise, were refused.
- **A write AXIS refuses:** the test's first read-only policy kept
  `{tmpdir}` writable inside a read-only `{workspace}`, which AXIS refuses as
  ambiguous, so AXIS never started. With the lease read-only as the ReadOnly
  envelope grants it (`workspace_read_only: true`, at `883a112`), AXIS
  refused the write at `open` (EACCES), the runner reported `apply_refused:
  which.txt: open: Permission denied`, and the lease was as it was. The check
  still failed on its pattern, which expected the message to start with
  `apply_refused` where the helper puts `rejected: ` before it.

Cost: the apply of 10 files took 16 to 20 ms (p95), and a sync point
committing 10 changed files (scan and apply) 73 ms alone and 74 ms beside a
harness holding 400 MiB, against 250 ms. Every other row was as in Phase 1d.

## Phase 2: the gateway's hold at the response (`8d31ed9`)

With `GAS_NATIVE_FILE_TOOLS=staged`, the inference plane holds each response
from its first tool call and the unified gateway judges each native call. On
Halo, the whole unit suite passed (1,729 tests, the hold's by name), and
`hold_e2e.mjs` ran a real Claude Code, 2.1.121 and 2.1.317, through the
gateway's own inference plane and verdicts to the scripted model:

- **A refused write:** a native Write to `.envrc` was not made. Claude Code
  ran `native_denied` and the model got its error; `native_denied` was never
  offered to the model; every later request carried the Write back in Claude
  Code's form and never `native_denied`; the ledger row named the path
  relative to the project.
- **An allowed edit** landed, its Read and Edit allowed in the ledger.
- **The split:** in a response with a GAS call before a native Edit, the
  Edit landed and the GAS call was not run, marked `split` in the ledger.
- **A ReadOnly turn and a path outside the project:** the Edit and the Write
  were refused and nothing changed.
- **Seven failed checks, all the harness's:** three per version read the
  model's answer from the scripted model's log, which keeps 40 characters,
  so the reason ("ReadOnly", "same response as file edits", "not a file
  under") was cut off; the refusals themselves were right. The experiment's
  own tests ran without `--test-reporter=spec`, so their summary line was
  not the one the script looked for. The checks now read the error results
  whole from the requests Claude Code sent, and at `2361e9f` every check
  passed for both versions, with the experiment's own tests (16).

## Phase 3: the commit at a sync point, by a test harness (`33db462`)

The harness probe writes in the view what Claude Code's native calls would;
the gateway's own commit (`native_commit.js`, with `native_check.js`) scans,
reads the bytes (`view_read`), justifies each change by the calls announced
for its file, and applies through the runner. On Halo (`view_commit_e2e.mjs`),
with the whole unit suite (1,745 tests) and the Rust tests passing:

- **Applied:** an Edit at the second occurrence, a new file, two Edits to one
  file, replace_all over repeated text, and an Edit kept in the file's own
  curly quotes, in one commit; the baseline taken and never in the lease; the
  next commit found nothing.
- **Divergence, and nothing applied:** a change no call announced, a Write
  that wrote other content, a link in the view, a call reported failed whose
  change was there.
- **A conflict, not divergence:** a lease file a tool changed since the
  view's copy was not applied, the view's copy was reset to the lease's, and
  the next commit found nothing.
- **Three failed checks, the test's:** they read the lease's file through a
  tool's output, which the client trims, and compared it with the exact
  content. The commit, the divergence and the conflict were as expected in
  each (the runner's report shows the conflict and nothing applied). The
  first fix, `base64 -w0`, failed the same way: with no newline, AXIS's last
  log line joined the base64 line, and the client drops every line AXIS logs
  on. The test now reads the file as wrapped base64 lines, and at `f3887f4`
  every check passed.

### Phase 3c: the commit in the request path (`38bd6f7`)

Each native write the hold releases is announced with its input; Claude
Code's next requests mark it done or failed; a request that offers tools and
carries every announced call's result is a sync point, where the unified
gateway commits on the turn lease, in the session sandbox's queue, before the
request goes upstream. A conflicted call's result is rewritten to the
conflict text in that request and every later one; divergence refuses that
request and every later one (409) without sending it upstream; each commit
that did anything is one `llm.native_commit` row. On Halo, the whole unit
suite passed (1,751 tests, the six new ones by name), with the Rust tests and
`hold_e2e.mjs` for 2.1.121 and 2.1.317 as before. The one failed check was
the script's: it compared the full commit id given as `EXPECT` with the
short one; the branch it ran was `38bd6f7`, and the scripts now take any
prefix of seven characters or more. In a live session the commit finds no
view filled yet; the fill at each turn's lease comes with lease switches
(Phase 5).

## Phase 4: Claude Code's rewind taken as a revert, by a test harness (`a39a7ca`)

A change with no call that takes a file back to a state it held this session
is a rewind. Each commit that applies records its files' states with the
lease; a state this lease held is taken, one from an earlier lease is judged
again as a Write of that content, and a refused rewind has its view copy
reset by the runner (`view_apply`'s new `reset`), with a note to the model on
the request's user message. On Halo, with the Rust tests (the reset's by
name), the whole unit suite (1,757 tests, the rewind's by name), a rootfs
rebuilt from the branch, and every VM e2e before it and the terminal e2e as
regressions, all passing, `view_rewind_e2e.mjs` drove the gateway's own
session against the runner:

- **Taken:** an Edit and then its rewind, a state this lease held, applied
  without judging the content again and marked `rewind` in the ledger with
  no call; a file made this session and rewound away, removed from the lease.
- **Judged again:** a rewind to an earlier lease's state, judged as a Write
  of that content, then applied.
- **Refused, never a failure:** not applied, the view's copy reset to the
  lease's, the model told in a note on the request's message, the refusal in
  the ledger, and the next commit found nothing.
- **Overtaken:** a rewind of a file a command changed since is a conflict:
  not applied, the view's copy reset, the model told.
- **Never held:** a revert to content the file never held this session is
  divergence; nothing applied and the session stopped.

The judge was a stand-in (it refused "secret"); the policy engines behind
the real one (`judgeRewind`) are covered by the unit tests. A ReadOnly lease
takes no rewind until approval is wired (#139).

## Phase 5: the view across turns, by a test harness (`3f5cb47`)

`native_view.js` keeps the lease the harness's view holds. A turn's first
native call waits for the view: the turn's lease seeded from the last (synced
back first), brought into the session sandbox and filled into the view. The
commit at a sync point runs under the view's lease; a lease revoked otherwise,
or gone from the sandbox, before its calls were kept has them dropped. After a
GAS call on the view's lease, the session sandbox copies its changes into the
view. On Halo, with the Rust tests, the whole unit suite (1,765 tests, the
view's, the executor's and the unified gateway's wiring by name), and every VM
e2e before it and the terminal e2e as regressions, all passing,
`view_turns_e2e.mjs` drove the gateway's own executor and view across three
turn leases:

- **Fill and copy back:** the turn's first native call filled the view from
  its lease; a GAS call on that lease was copied back, its states rewind
  targets, and the next commit found nothing.
- **Under the view's lease:** a native Edit committed under it; a rewind to
  what the GAS call left taken as this lease's state.
- **The switch:** the next turn's lease seeded from the last, synced back
  first, and filled; the fill wrote nothing, and the next commit found
  nothing. Its Edit committed under the new lease, the last turn's untouched;
  a rewind to the last turn's state judged again, then applied.
- **Not kept:** a lease revoked before its calls were kept applied nothing,
  the result said so and the drop was in the ledger; the next turn's fill
  reset the view. A lease gone from the sandbox dropped its calls too, and
  none of them reached the host.

## Phase 6: the gate, and Claude Code on its view with a real model (`4d90349`, `c91a984`)

`GAS_NATIVE_FILE_TOOLS=staged` refuses to start without `HARNESS_IN_VM=1`,
`HARNESS_TTY=1`, Firecracker at high assurance, `GAS_UNGOVERNED_TOOLS`
`strip-all` or `refuse`, the harness at `/work/project` and the hook-safe
launch flags; the native baseline is a pinned policy file beside the catalog,
its owner's; each commit is applied under its lease's own AXIS policy, and a
refused apply stops the session with `apply_refused`.

At `4d90349`, on Halo: the Rust tests, the whole unit suite (1,774 tests, the
gate's and the baseline's by name), every VM e2e, the terminal e2e, and the
gate itself (a gateway with the setting and without what it needs did not
start, and said what) passed. The real-model e2e did not reach the model: its
first prompt, sent in one burst, read as a paste, and its Enter stayed in the
input box. At `c91a984`, which changes only that test to press Enter on its
own, `halo_claude_native_e2e.sh` passed with Claude Code 2.1.121's own
interface in the session VM and the frontier model behind the gateway (the
unit suite and the terminal e2e skipped, the rest again passing):

- Claude Code started at `/work/project`, its view, under the hook-safe flags.
- **Turn 1:** its own Write made `notes.txt`; allowed at the hold, committed
  into the turn's lease at the next request.
- **Turn 2:** its own Edit changed it; committed into the new turn's lease.
  Each turn's first native call filled the view from its lease (nothing
  written: the new lease was the last one's copy).
- **Rewind:** a double Escape opened its menu, "Restore code" put the file
  back, and the next prompt's request committed it as a rewind under the
  lease it was made in, to the state the Write had made.
- No divergence, nothing refused or dropped; `axis.session_start` named the
  baseline; the file on the host was `hello`, what GAS kept.

Not covered here: Claude Code 2.1.317 in this e2e (Phase 2's hold ran on it),
a write in a ReadOnly turn held for an approver (#139: refused until then),
and the cost with the harness running (`view_cost.mjs`, `RUN_COST=1`).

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

## Batch B, on the host (`check_batch_b.sh`, at `5001acd`)

With the interactive launch's flags (`--bare`), on 2.1.121 and 2.1.317. The
two versions agreed on every check.

- **`--bare` offers only Bash, Edit and Read.** `--tools` narrows that set but
  can't add to it, so Write, Grep and Glob are never offered under `--bare`.
  That's why checks 1 and the Write cases of 5 weren't answered here; batch C
  reruns them under the hook-safe flags.
- **Check 2:** Claude Code runs a native Edit and an MCP call from the same
  response one at a time, in the response's order. The Edit wrote the file 6
  ms before a 3 s MCP call began when it came first, and 6 to 14 ms after the
  call ended when it came second.
- **Check 4:** after a change made outside Claude Code, "Restore code" puts
  back Claude Code's own copy from before its edit, overwriting the outside
  change. The next request tells the model nothing: the history still says
  "has been updated successfully", and on 2.1.317 even "(file state is
  current in your context — no need to Read it back)".
- **Check 5:** `edit_check.mjs` accepted every real Edit and refused a planted
  line in each one. That covered a plain edit, `replace_all` over repeated
  text (`aaaa` to `bb`), curly quotes in the file (Claude Code kept them), a
  CRLF file (matched with `\n` read as `\r\n`), no trailing newline, a deleted
  line, trailing spaces in a `.md` file (kept), and a tab with non-ASCII. The
  exception was trailing spaces in a `.py` file: Claude Code strips them from
  `new_string` (`a = 2   ` was written as `a = 2`), which the check now
  allows. A non-unique `old_string` and a missing one were refused by Claude
  Code with the file unchanged.
- **Check 8:** `/compact` sends the history as blocks, the tool calls among
  them (2 `tool_use`, 2 `tool_result`), so the gateway can restore a denied
  call there as in any request.
- **Check 9:** both versions waited 150 s for an answer, with a ping every 5 s
  and without, and printed it with no retry.
- **Check 11:** under `--strict-mcp-config` a project `.mcp.json` is ignored:
  no planted tool was offered and no MCP request was made.
- **Check 7, Landlock:** on Halo's kernel (6.18.44, Landlock ABI 7), a write
  rule on a directory holds through a bind mount of it, put on the view or on
  the mount point. A write elsewhere is refused.
- **Check 12, on the host:** none of 20,000 back-to-back writes left the
  change time unchanged; the smallest step was 0.012 ms. The guest kernel is
  still to measure.

## Batch C, on the host (`check_batch_c.sh`, at `81f72be`)

The same on 2.1.121 and 2.1.317:

- **The hook-safe flags work with the file tools.** Under `--setting-sources
  "" --strict-mcp-config --tools Read,Edit,Write`, without `--bare`, Claude
  Code offered Read, Edit and Write (and `DeferredToolPlaceholder` on
  2.1.317). Of a planted project hook, local hook, user hook, project MCP
  server and `CLAUDE.md`, none got in. The launch's own `--bare` kept them out
  too, but offers no Write.
- **Check 1:** under the hook-safe flags, Grep and Glob are offered and ran,
  and the probe saw them start no process. It polled `/proc` every 2 ms, since
  Halo has no `strace`. The harness profile in the session VM, which refuses
  every new process, is the stronger test.
- **Check 5 passed:** the edit check accepted every Edit and Write Claude Code
  made, under both flag sets, and refused a planted line in each. That
  includes the trailing spaces it strips outside Markdown, a new file in new
  directories, and Write over a CRLF file (written as announced).

## Batch D, in a session VM (`check_batch_d.sh`, at `8d38e59`)

Firecracker, 2 vCPUs, 984 MiB (896 free, no harness running), guest kernel
6.18.25. `guest_cost.py` ran as the tool user under the sandbox's policy, on
10,000 files and 202 MB, with the files in the page cache:

| Step (section 10) | Measured | Target |
|---|---|---|
| Sync point, no changes: read and hash every file | 129 ms (`sha256sum`; Python SHA-256 146 ms, `b2sum` 172 ms, Python BLAKE2b 213 ms) | 150 ms |
| Stat walk of the lease | 9.6 ms (`du -a`; Python 58 ms) | 50 ms |
| Copy back after 10 changed files, walk included | 60 ms | 150 ms |
| Copy back after 2,000 changed files, walk included | 245 ms | 2 s |
| Turn switch, the new lease matching the view, both walked | 111 ms | 150 ms |

Every row is within its target. A full refill of the view took 859 ms.
Check 12 in the guest: none of 20,000 back-to-back writes left the change
time unchanged; the smallest step was 0.046 ms.

What the sandbox refused on the way, which the runner's own copy has to
avoid as well: reading `/proc/meminfo` as the tool user, and copying a
directory's mode and times (`copystat`). Each refused operation is logged
into the call's output, and a call returns at most 1 MiB, so per-file
extended-attribute copies of 10,000 files overflowed it.

Still to measure: the same with the harness running beside it (its Node
process takes part of the 984 MiB, so a 200 MB tree may not stay cached),
and with BLAKE3 across both vCPUs instead of single-threaded SHA-256.

## Batch E, with the real model (`check_batch_e.sh`, at `116f2bc`)

claude-sonnet-4.6 through an Anthropic-compatible model gateway, Claude Code
under the hook-safe flags with Read, Edit and Write offered, one task: make `greet.py` return
"hi, " instead of "hello, ".

On 2.1.121:

- **Check 8 passed.** The proxy turned the model's first Edit into a call to
  `native_denied` and restored it, in Claude Code's form, in every later
  request.
  - The upstream accepted every request, with thinking on and off.
  - The restored block was the same in every request.
  - The prompt cache's read kept growing across the restore: 7,748, then
    7,909, then 8,109 tokens. The baseline with no rewrite went 7,748, then
    7,909.
- **After the denial the model did not make the edit again,** though the
  error said "Make the same call again". For the approval flow, where the
  model is expected to retry once the approver says yes, the `native_denied`
  text needs the same care as the conflict error's.
- **Check 10:** given "GAS did not keep this edit: a command changed greet.py
  after you read it … Read greet.py again, then make your edit on what it
  holds now", the model called Read, then Edit, and the edit landed on the
  changed content. It did not retry blindly.

The rerun at `685098b` showed why the model did not retry: it called
`mcp__probe__native_denied` itself, because the proxy's MCP server offered
it, then replied. So the gateway must take `native_denied` out of the tools
it forwards. With thinking on, all 4 requests asked for thinking, and the
answers carried a thinking block.

On 2.1.317 the upstream refused every request with a 400, the baseline's too,
so this is 2.1.317 against this upstream, not the rewrite. This Azure
deployment of claude-sonnet-4.6 refuses two things 2.1.317 sends:
`output_config.effort` ("requires a model that supports per-tu…"), and
`role 'system'` in the messages ("not supported on this model", P0-2's
system message). A gateway in front of 2.1.317 has to translate both.

### Batch E again, at `3f2cdc6`: `native_denied` not offered, 2.1.317 translated

With `native_denied` taken out of the forwarded tools, the model retried its
Edit after the denial, and the edit landed. That held on both versions,
thinking on and off. Translated for this upstream (`output_config.effort`
dropped, the system message moved into the system prompt), 2.1.317 passed
check 8 as 2.1.121 did:

| | 2.1.121 | 2.1.317 |
|---|---|---|
| Cache read, baseline | 7,683, 7,839 | 2,597, 3,356 |
| Cache read, an Edit denied then restored | 7,683, 7,844, 8,044 | 2,597, 3,356, 3,558 |
| The same with thinking (one thinking block in the answers) | 7,689, 7,852, 8,054 | 2,601, 3,364, 3,568 |
| After the conflict error | Read, then Edit | Read, then Edit |

## Check 12: every writer of a lease in the guest

From the runner's code (`sandbox-runner/src/lib.rs`), the runner takes five
requests. Two of them write in a lease:
- **Exec:** a tool call as uid 10001, and the runner clearing `.axis-tmp`
  after it, before the call returns;
- **Import:** an archive unpacked into the lease.

The others don't. Export reads. StartHarness writes `.mcp.json` and
`.claude.json` in the harness's home. A call's policy goes to its own
`call_policy_dir`. Both writers go through the gateway's one-at-a-time
sandbox queue, so recording after each one sees every change.
`.axis-tmp` is in `CHANGES_SKIP` and stays out of the view.

## Check 7, in part: AXIS policies and the stable path

The policies in `stack/platforms/halo/axis-policy-*.yaml` name no lease path.
They grant `{workspace}`, which AXIS takes from the call's working directory
(`check_real_cwd`, `sandbox-runner/src/lib.rs`). With the call's lease mounted
at `/work/project` and the call run there, the policy text does not change.
What does change is the runner's check that the working directory is under
`/work/session` (`validate_cwd_path`, `check_real_cwd`). Still to check: a
per-call mount namespace in the runner, and Landlock's rule on the view
through the mount.
