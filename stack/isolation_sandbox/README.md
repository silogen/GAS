<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Isolation sandbox

One isolated sandbox per agent session, booted on the session's first tool
call and kept warm, so every later call runs inside it without paying a boot.
By default, each call runs under the AXIS policy of the lease making it, in that
lease's own directory. The default backend is a Firecracker microVM;
containers (runc) are supported where KVM is not (see
[Backends and profiles](#backends-and-profiles)).

```
host (trusted)                                    microVM per session (untrusted)
┌──────────────────────────────┐                 ┌──────────────────────────────────┐
│ gateway/tool_plane           │                 │ sandbox-init (PID 1, then exec)  │
│   decides: lease, admission, │                 │ sandbox-runner                   │
│   policy, audit              │                 │   setpriv uid 10001 →            │
│        │ client/             │                 │   axis run --policy <lease's> →  │
│        ▼ isolation_sandbox.js│                 │   tool process, cwd <lease_id>/  │
│ sandbox-helper  ─────────────┼── vsock 10240 ─▶│ /work/session  (vdb, 10001:0700) │
│   create, exec, startHarness │                 │ /harness (vdd, ro, uid 10000)    │
│   import, sync_back, destroy │◀─ vsock 10241 ──│ guest-proxy :13400 (a wire)      │
│   attach_terminal (filtered) │◀─ vsock 10242 ──│ harness pty (the runner relays)  │
│ firecracker (VMM, no NIC)    │                 │ harness uid 10000, tools 10001   │
│                              │                 │ /skills (vde, ro, when set)      │
└──────────────────────────────┘                 └──────────────────────────────────┘
```

The diagram shows `per_call` (the default). The dev-only
`GAS_EXPERIMENTAL_AXIS_MODE` must agree at gateway and helper startup. Set it
before building a template. The guest gets the pin from the kernel command
line. Runner protocol v3 requires it at template readiness and hello; deploy
the helper, guest rootfs and client together. Create, each exec and
`release_lease` carry the mode. Each exec names the lease explicitly, checked
against the broker's one-use receipt, independently of its directory.

The other two modes require high-assurance Firecracker, broker receipts and
lease limits. Neither supports the staged view or services. `per_lease` starts
one `setpriv … axis run --policy <P> -- sandbox-runner --lease-supervisor`
per lease in a dedicated cgroup. The pinned native Linux AXIS launcher writes
its `started, pid=` line to the same pipe as the supervisor's `Ready` frame.
Either can arrive first. The guest waits for both, checks that their PIDs
match and verifies cgroup membership before sending the first command.
A different launcher or log format that does not provide this handshake
fails startup. Private pipes carry commands; the guest checks the immutable
binding and removes command descendants between calls.
Release stops and reaps the supervisor before export. A dead supervisor,
broken protocol or unverified cleanup prevents reuse and export. `none` skips
the AXIS probe and runs commands through the same privilege drop, cgroup and
workspace setup without AXIS. The selected policy digest records admission,
not AXIS enforcement. GAS and the outer microVM remain; **do not rely on
AXIS's separation of lease directories in this mode**.

When `harness_http_unix` is set on the helper, guest `axis-channel guest-proxy`
listens on `127.0.0.1:13400` and dials vsock CID 2 port `HARNESS_VSOCK_PORT`
(10241). The helper splices those bytes to the gateway unix HTTP socket. No
NIC. Completions leave only through that vsock. The helper does not parse HTTP.
A side that closes is closed on the other at once: the gateway drops an idle
keep-alive connection after 5 s, less than a slow model takes to answer, and
the harness's next request must not go out on it to a reset.
Each sandbox's relay holds at most `MAX_RELAY_CONNECTIONS` connections at once
(`harness_forward.rs`); one over that is closed as it arrives, and the relay
ends with its sandbox.
Product default is `HARNESS_IN_VM=1` (harness uid 10000 in this VM).
`HARNESS_IN_VM=0` keeps host Claude (older Halo e2e, SWE `claude_job.sh`).

A harness started with a `tty` (`startHarness({ tty })`; the gateway's
`HARNESS_TTY=1`) runs on a pty in the guest, as its controlling terminal
(the runner makes it a session leader on the pty before its profile applies):
the harness's own interface, not a `-p` run. The runner dials vsock CID 2 port `TERMINAL_VSOCK_PORT` (10242) and relays
the pty in frames (`sandbox-protocol`'s `terminal.rs`): output and the exit up,
keys and sizes down. The sandbox's owner attaches with `attach_terminal` on the
control socket (`client/terminal.js`; `scripts/gas_terminal.mjs attach` from a
terminal), one client at a time, and reads the output only as the helper's
filter passed it. A detach leaves the harness running; the next client gets
its modes set again and a redraw. A backend without the port (containers)
refuses a start with a `tty`. A person whose session the gateway's session
door started attaches through that door instead: the gateway attaches here as
the sandbox's owner and relays, once the broker has checked the attach against
the work's lease (`gateway/door_terminal.js`).

A start may carry `claude_json`, Claude Code's first-run state (onboarding
done, the guest key and the working directory accepted). Before the start the
runner writes it to `$CLAUDE_CONFIG_DIR/.claude.json`, under the harness home,
as the harness user, if no such file is there yet: a real directory (a symlink
the harness left is replaced), the file created and never opened. Keys other
than that state (`mcpServers`, hooks) are refused. The broker's receipt covers
it, as it covers the rest of the start.

### The view

A helper whose config has `"view_drive": true` gives each sandbox one more
drive, the view (label `gas-view`), last, after the skill set's when there is
one: `vde` without a set, `vdf` with one. The guest finds it by its label and
mounts it at `/work/view`,
`nosuid`, `nodev` and `noexec`, owned by the harness user. It is the staging
copy of one lease that Claude Code's own file tools work on under the
gateway's `GAS_NATIVE_FILE_TOOLS=staged`:

- **One path on both sides.** A harness started with `view` runs in a mount
  namespace of its own, with the view at `/work/project`, its working
  directory, and `/work/session` covered by an empty read-only tmpfs: no
  lease is in its sight. A tool call with the stable path sees its own lease
  at `/work/project`, so a traceback names the path the harness edits. The
  harness profile gets one more write rule, for the view. Its MCP config goes
  in the harness's home, the path the launch names, never in the view. A
  helper without the drive refuses a harness with `view`.
- **Fill** (`view_fill`) makes the view hold one lease's files, in place, file
  by file: what GAS never syncs (`.git` internals, `.envrc`, editor and agent
  configs, virtual environments, Python bytecode) and anything no native file tool makes (links, FIFOs, a second
  name) is never copied in, and what GAS never syncs that the harness wrote
  there stays.
- **Scan** (`view_scan`) hashes every file in the view with BLAKE3, never
  following a link, and reports each change since the fill or the last apply,
  its before and after, and each entry no native tool makes. It keeps the
  bytes of what changed, so what is checked is what is applied.
- **Read and apply** (`view_read`, `view_apply`): the gateway reads the kept
  bytes and the lease's file, decides, and the runner writes each change it
  allows into the lease through `axis-channel apply`, as the tool user under
  the lease's AXIS policy, only if the lease's file is still the one the
  change was based on. One that is not is a conflict: not applied, and the
  view's copy reset to the lease's, as is each change the gateway refused
  (`reset`). A write AXIS refuses is `apply_refused`, never swallowed.
- **Copy back** (`view_copy_back`), after a tool call that can write the
  lease: what the call changed, by inode, size and change time against the
  runner's record of the lease (a file in the same timestamp step as the
  record is hashed anyway), is copied into the view. It is never a mirror:
  what is only in the view stays.

Every writer of a lease (a call, the apply, an import) records what it wrote
before the next one runs, so the next copy back copies only what a call
changed. The gateway's side, which lease the view holds and when it commits,
is `gateway/tool_plane/native_view.js`.

In the default configuration the gateway decides, the helper executes,
and the runner and AXIS contain the command.
Neither the helper nor the runner evaluates a lease or a policy: the gateway
sends the policy text with each call, and the runner only writes it where the
tool cannot change it.

## Components

| Component | Runs | Does | Does not |
|---|---|---|---|
| `client/isolation_sandbox.js` | in the gateway | `createSessionSandbox`, `describeHelper`, `exec`, `startHarness`, `bindInfo`, `importPath`, `syncBack`, `exportWorkspace`, `close`; `exec` returns the same shape as `runInSandbox` | write audit events (the gateway does) |
| `client/terminal.js` | in a terminal client | `attachTerminal`, the terminal's frames, the modes to undo on leaving | draw anything the helper did not pass |
| `sandbox-helper` | host, as its own account (`gas-sandbox` in the installed services) | identifies callers by kernel uid (`SO_PEERCRED`); boots one VM per `create`; forwards `exec` / `startHarness`; relays a harness's terminal to the sandbox's owner through an allow-list filter (`term_filter.rs`); packs the read-only harness drive and, when configured, the skills drive; reaps idle and orphaned VMs (not while a detached harness is alive); verifies kernel/rootfs sha256 and the skill set's digest | read leases, choose policies, trust anything the VM says, open the gateway's state tree |
| `sandbox-runner` | inside the VM | authenticates with a one-time token and checks the pinned mode; in `per_call` (default), probes AXIS, runs each call as `setpriv … axis run --policy <P> -- argv` (`<P>` the baked policy or the call's) with any supplied limits, and kills every uid-10001 process when the call ends; runs `startHarness` as uid 10000 under the harness profile (Landlock and seccomp, not AXIS; on a pty it relays, with a `tty`), streams exports | accept an image, a uid, or a `cwd` outside the workspace from a request; start a harness it cannot confine |
| `guest/` | build time | rootfs (runner, AXIS, `axis-channel` guest-proxy, fixed policy, canary), `sandbox-init`, kernel requirements | contain secrets or network tools |
| `axis-channel` | host mint + guest proxy | mints SCM_RIGHTS HTTP fds; in-guest listens `127.0.0.1:13400` and dials vsock 10241; `harness-probe` checks the harness profile from inside it (Halo e2e), and tells `run_vm_gateway.sh --prompt` whether claude still runs | parse HTTP, sit with the ledger |

## What a sandbox costs

Historical measurements for the default per-call configuration on Halo
(Firecracker, Ryzen AI Max+ 395, 2 vCPU / 1 GiB, AXIS 0.3.5 enforcing).
These are not protocol-v3 validation or a comparison of isolation modes.

| Step | When | p50 |
|---|---|---|
| create | once per session | ≈145 ms (boot + AXIS probe); ≈55 ms restored from the snapshot template |
| exec | every tool call | ≈15–18 ms (host AXIS per call: ≈16–21 ms) |
| import / sync_back | a lease's first call, new envelope / session end | ≈3 ms each for a small tree |
| destroy | once | ≈55 ms |

A fresh VM per call costs ≈410 ms on the same box. With one VM per session
and several leases in it (`experiments/latency_bench/session-bench.sh`): the
session sandbox is ready in ≈62 ms from the snapshot (≈178 ms cold), a lease
joining it pays ≈20 ms on its first call, a warm call is ≈20 ms, and releasing
a lease (sync-back, VM stays up) ≈3 ms. Details in
[`../../experiments/latency_bench/RESULTS.md`](../../experiments/latency_bench/RESULTS.md#per-session-microvm).

**Snapshot template** (on by default; `"snapshot_template": false` boots
every sandbox instead). At startup the helper boots one template VM, waits for
mode-specific readiness, and takes a full snapshot (≈1 s, once); if that fails, the
helper does not start. Every sandbox is then restored from it. Each clone
still has its own VMM, its own workspace and token drives, and private
copy-on-write memory. What differs from a cold boot:
- When the mode requires an AXIS probe, its result comes from the template.
  It is not a new probe per clone or evidence that a command ran.
- Clones start with identical memory. The kernel reseeds its RNG on restore
  from Firecracker's VM generation ID (`build-kernel.sh` requires
  `CONFIG_VMGENID`; not yet checked inside a running clone), and tools are
  fresh processes. The runner's own address layout is shared.
- The guest clock is set from the host time written on the token drive
  (≈20 ms behind).
- The template boots with shadow stacks off (`clearcpuid=519`). Firecracker
  1.13 does not snapshot the CET state that 6.18 KVM exposes.
- After restore, user-space writes to the serial console stall. The template
  runner logs to `/dev/kmsg` instead.

## Backends and profiles

Two backends run the same guest image, runner, AXIS and fixed policy.
They differ in what sits between a tool and the host kernel:

| `backend` | Kind | Between the tool and the host kernel | `assurance` |
|---|---|---|---|
| `firecracker` | `"kind": "firecracker"` | a guest kernel in a microVM | `high` |
| `container` | `"kind": "oci"` (runc or crun) | nothing: the host kernel, namespaces, cgroups | `low` |

Every sandbox handle carries `backend` and `assurance`, and the gateway
records both in the ledger (`axis.toolcall.sandbox`, `axis.sandbox_release`).

On Halo, on SWE-bench session shapes, one sandbox per session: Firecracker
restored from a snapshot launches in 57 ms, −0.1 ms per call vs host AXIS;
the oci backend launches in 154 ms, +3.3 ms per call. See
[`../../experiments/session_replay/REPORT.md`](../../experiments/session_replay/REPORT.md).

**Profiles.** `"profile"` in the helper config:
- `high_assurance` (the default): only `firecracker`. A config naming another
  backend is rejected. If Firecracker cannot start (no `/dev/kvm`, bad
  artifacts), the helper exits instead of falling back.
- `standard`: any backend. `"kind": "auto"` takes the first candidate in
  `prefer` that starts on this host. The recommended order is Firecracker,
  then container: [`helper.standard.example.json`](helper.standard.example.json).

The gateway has its own profile. With `SANDBOX_PROFILE=high_assurance` it
refuses a sandbox whose `assurance` is not `high`, and refuses every call when
`SANDBOX_SOCKET` is unset instead of running it with host AXIS. Unset means
`standard`. Any value it does not understand means `high_assurance`.

**The oci backend.** One container per sandbox, started with no network, a
read-only root, all capabilities dropped except those the runner needs to
drop to the tool user, `no-new-privileges`, and memory, CPU and pid limits.
The workspace is never bind-mounted. It is streamed in as a tar before the
runner starts and lives in the container's own volume, so the host tree only
changes through export and sync-back, with the same filter as the microVM
(links, git internals, `.envrc`, agent configs refused). The token
and the runner's socket are in `/run/session-sandbox`, which the guest AXIS
policy denies to tools; the runner deletes the token before any tool runs,
and the helper removes the socket once the runner has connected. Tested with
rootless podman.

## Security properties

The AXIS probe, process lifetime and per-call limits below describe
`per_call` (the default). Testing that mode does not establish the same
properties for the experimental modes.

- **Only one way in.** The VM has no network interface. Its only channel is a
  vsock that Firecracker forwards to a Unix socket in a 0700 directory. The helper
  opens that parent `O_DIRECTORY|O_NOFOLLOW`, verifies mode 0700 and our uid,
  then **bind-to-temp-then-rename** (`bind_private` — `bind(2)` has no flags).
  On the runner's port it accepts exactly one connection, then deletes the
  listener. The terminal port stays open for a harness started on a terminal
  (below). The helper that terminates vsock is a host-side TCB component; see
  [`../HARDWIRE.md`](../HARDWIRE.md).
- **Authenticated runner.** A 256-bit token reaches the guest on its own read-only
  block device, which only root can read. It is not passed on the kernel command
  line, because any process can read that. The runner reads the token, deletes it,
  and presents it once. The helper compares it in constant time.
- **Fail closed on AXIS.** Before it accepts any work, the runner tries to read a
  canary file through AXIS. The canary is readable by the tool uid but lies outside
  every path the policy allows. It also scans AXIS output for skipped-rule markers.
  If the canary is readable or any rule was skipped, the helper refuses the sandbox
  (`not_enforcing`). Every exec also reports any `degraded` markers it sees.
- **Tools are not the runner.** The runner is root inside the VM. Tools run as uid
  10001 with groups cleared, `no_new_privs` set, and every capability dropped.
  A call's processes end with it: after each call, and before any export or
  import, the runner kills every uid-10001 process (`cmd &` and `setsid`
  included), so nothing races it while it works on the workspace. AXIS ends
  them too: `axis run` destroys its sandbox when the command exits. A
  background job works within one call, not across calls. Its `cwd` must not
  go through a symlink. The harness is uid **10000** and is not on that kill
  list. Lease directories stay `10001:0700`, so uid 10000 cannot `open()`
  leftovers (DAC). Sibling AXIS commands still cannot name the leftover path
  (M1). Guest root can still see guest copies; that is the VM-vs-host cut.
- **The harness's profile.** The runner starts every uid-10000 process
  (`startHarness`, detached or waited for) under a guest-kernel profile it
  applies in the child before exec (`crates/sandbox-runner/src/harness_profile.rs`).
  The child drops to uid 10000 with groups cleared, `no_new_privs` set and every
  capability dropped, as tools do, then:
  - Landlock: it may execute only `/harness`, the ELF loader and `axis-channel`,
    and write only `/home/harness` and `/tmp`, which `sandbox-attach` and
    `sandbox-init` mount `noexec`, so nothing it writes runs, through the
    loader or `dlopen` either; TCP may only connect to guest-proxy's port, and
    nothing binds; signals and abstract unix sockets reach only its own
    processes. Reads stay with DAC.
  - seccomp: no new process (threads only), no ptrace, `process_vm_readv` or
    `process_vm_writev`, `process_madvise`, `pidfd_getfd`, `kcmp`, bpf,
    `perf_event_open`, keyrings, mounts, namespaces, io_uring, userfaultfd,
    kexec or modules; sockets only `AF_UNIX`, and over `AF_INET` and
    `AF_INET6` a TCP stream (`SOCK_STREAM`, protocol 0 or TCP, with or
    without `SOCK_NONBLOCK` and `SOCK_CLOEXEC`), since Landlock's network
    rules are TCP's: no UDP, raw, SCTP or MPTCP socket to bind or send past
    them; a memfd only with `MFD_NOEXEC_SEAL`.

  `startHarness` refuses any other program up front, and refuses to start at
  all (`harness_profile_unavailable`) where the kernel has no Landlock ABI 6 or
  no seccomp filters. Claude Code 2.1.317 runs nothing besides itself and starts
  no process. 2.1.121's start-up checks (`git`, `npm`, an IDE check through
  `ps`, its own `rg`) are refused. A harness on a terminal runs under it too,
  made a session leader on its pty first. So a command a person types after
  `!` in Claude Code's interface, which Claude Code runs itself, without the
  model, and which the launch's `--disallowedTools Bash` does not stop, starts
  nothing.
- **Per-call policy.** A call may carry AXIS policy text. The runner writes it
  to `/run/axis-call-policy/call-<sha256>.yaml`. It creates that directory
  0755 before any tool runs and checks before every write that it still owns it
  and that no one else can write it, so a tool can read the policy but never
  change it. Without policy text a call uses the baked policy. The canary probe
  runs with the baked policy only.
- **Per-call limits.** A call may carry limits (`tasks`, `memory_mb`,
  `cpu_millis`). The runner writes them to `/sys/fs/cgroup/gas-call`
  (`pids.max`, `memory.max` with no swap, `cpu.max`) and starts the call in
  that cgroup, so AXIS and everything it forks share them. Calls run one at a
  time and end with their processes, so one cgroup serves every call, each
  under its own limits. Where the runner cannot make the cgroup (no cgroup v2,
  a controller missing), it refuses the call rather than run it unlimited.
  `memory.max` never exceeds the machine's `MemTotal` less a reserve (a
  quarter, at least 256 MiB) for the harness, the runner and guest-proxy: a
  lease's 8 GiB in a 2 GiB VM would otherwise be no limit, and one tool would
  run the guest, and the harness with it, out of memory.
- **Scratch space.** A tool's `TMPDIR` (and `TMP`, `TEMP`) is
  `<cwd>/.axis-tmp`, AXIS's `{tmpdir}`, which every lease policy grants.
- **Env allowlist.** A request may set only allowlisted variables (`TERM`,
  `LANG`, `GIT_AUTHOR_*`, …). `LD_*`, `GCONV_PATH` and `BASH_ENV` can never
  reach a tool.
- **No host mount.** The workspace is copied into a per-sandbox ext4 disk with
  `mkfs.ext4 -d`, which keeps symlinks as symlinks and never follows them. The VM
  cannot write to any host path.
- **Read-only skill set.** The helper packs a hashed copy of the set, never the
  source, and attaches it read-only; nothing in the VM can change it, and a call
  reads it only where its policy grants `/skills` ([Skill set](#skill-set)).
- **Hostile export.** An export lands in a fresh directory, never in the source
  tree. Only regular files and directories are written, so links and device nodes
  are skipped and `..` paths are refused. Files that make host tools run
  commands are refused, at any depth:
  - in a `.git` directory, everything but objects, refs, logs, the index and
    HEAD-like files (so no hooks, config, `info`, `commondir`, modules or
    worktrees), and a `.git` *file* (a `gitdir:` redirect);
  - `.envrc` (direnv) and `.mise.toml`;
  - agent configs: `.claude/`, `.cursor/`, `.codex/`, `.gemini/`, `.mcp.json`;
  - `.devcontainer/`;
  - editor configs, which can point an extension, a task or a run
    configuration at a program in the workspace: `.vscode/`, `.idea/`, and
    any `*.code-workspace` or `*.run.xml` file;
  - virtual environments (`.venv/`, `.venv-*/`), whose `.pth` files run when
    an editor picks one up;
  - `node_modules/`, whose code host `node`, `npm test` and editors run;
  - Python bytecode: `__pycache__/` and any `*.pyc` or `*.pyo` file. Host
    Python runs an unchecked hash-based `.pyc` instead of the source beside
    it, and a lone `mod.pyc` where no `mod.py` is.

  At sync-back the host lease workspace keeps its own copies of these (its
  `.git/config`, hooks, `.envrc`), unless the sandbox removed the directory
  that held them. The sandbox can neither change nor add them.
  Entries a hostile archive makes conflict (a duplicate name, a file where a
  directory is expected) are skipped. Everything skipped is listed in the
  result. A sync-back that fails leaves the host tree as it was. The runner
  sends the archive's sha256 with its size; an archive that arrives with
  another digest, or does not extract, is exported again, up to three times;
  the result's `retries` (and the lease's `axis.sandbox_release`) names each
  one asked for again, with both digests. Firecracker before 1.14 damages
  the stream this way with 6.17 and newer guests (a 32 KiB run sent twice);
  the pinned 1.17 did not in 200 rounds on Halo. A helper built with
  `--features fault-injection` takes `damage_exports: N` in its config and
  changes one byte of each of its first N exports, so the re-export, and a
  sync-back that gives up, run on a real sandbox
  (`stack/scripts/sync_reexport_halo_probe.mjs`); any other build refuses the
  field. A repeated block of an archive's
  zero tail leaves the archive whole and its digest right; the zeros it adds
  before the runner's next reply are skipped. Archive digests were introduced
  in runner protocol 2. The current helper requires protocol 4 and refuses
  older guest images at template startup or cold boot. The guest rootfs and
  helper must come from the same revision.
- **A cancelled exec is dead before it answers.** While an `exec` waits, its
  caller may write `{"cancel":true}` on the connection. An exec still waiting
  for the sandbox never runs. A running one gets the runner's `cancel`: the
  runner kills the call's processes as at its deadline (with AXIS per lease,
  what the call started in the lease's cgroup) and only then answers,
  `timed_out` with `request cancelled`. A runner whose helper connection
  closes does the same before it ends. The client (`exec({ signal })`) sends
  the cancel on abort and waits 15 s for that answer; without it, the call is
  a `timeout` whose command may still run.
- **A terminal is drawn on the host.** A harness on a terminal writes bytes that
  the developer's terminal emulator obeys, and an emulator can write the
  clipboard (OSC 52), show a link whose target is not its text (OSC 8), or
  answer a query by typing into whatever reads the terminal next (a title
  reported back, DECRQSS). The helper therefore passes the pty's output through
  an allow-list (`term_filter.rs`, in the shape of the VT500-series parser):
  text, and what a TUI draws with (SGR, the cursor, erasing and scrolling, the
  alternate screen, bracketed paste, synchronized output, focus and mouse
  reporting). Every other sequence is dropped whole and counted, never
  rewritten: every OSC, DCS, APC, PM and SOS string, every query, C1 controls
  raw or as UTF-8, invalid UTF-8, and any sequence carrying a number over 9999
  (no screen needs one, and emulators have mishandled huge counts). A sequence
  split across reads is judged as one, and only whole units go on.
  - What the filter passes still draws anything, a fake "detached" screen
    included. So the client (`scripts/gas_terminal.mjs`) owns the window
    title while attached ("GAS: <sandbox> (Ctrl-Space detaches)"), which the
    harness cannot set, and gives the old title back when it leaves.
  - Any guest process can dial the terminal port. A connection is the
    terminal only if its hello carries the runner's one-time token, compared
    in constant time, and the request id of the start waiting for it; any
    other connection is dropped.
  - The harness never holds the pty's master (it is opened close-on-exec),
    and its keys and sizes come only from the attached client, which must be
    the sandbox's owner by kernel uid, one at a time.
  - When the host's end closes, the runner hangs up the pty, which ends the
    harness's session.
- **Ownership.** A sandbox belongs to the uid that created it. Any other uid gets
  `not_found`. The workspace source must be below `workspace_roots` and owned by
  the caller. With `import_archive` and `fetch_archive` the helper never opens
  the caller's files at all: the caller packs and applies them itself with
  `sandbox-helper tree pack|unpack`, run as the caller.
- **No leaks.** Idle sandboxes are destroyed after `idle_timeout_ms`. On startup the
  helper kills VMs left over from a previous run and deletes their state.

**VMM jail** (firecracker backend, on by default; `"jail": {"bwrap": <path>}`
if bubblewrap is not at `/usr/bin/bwrap`, `"jail": {"enabled": false}` to turn
it off, which the helper logs as a warning). With the jail on and no
bubblewrap, the helper refuses to start. Firecracker's own jailer needs root,
so the helper uses bubblewrap instead. Ubuntu 24.04 blocks bubblewrap's user
namespace until an AppArmor profile is loaded, once, as root:
`sudo bash stack/platforms/halo/bwrap_userns.sh --install` (without `--install`
it only checks). Each Firecracker process gets fresh user, mount, pid,
network, ipc, uts and cgroup namespaces, no capabilities, `no_new_privs`, an
empty environment, and a read-only root holding only its binary, kernel,
rootfs and `/dev/kvm`, plus its own sandbox dir (and the snapshot template,
read-only). A guest that escapes into the VMM then sees no desk-user files
but that sandbox's own, and has only a loopback interface. Checked on Halo from
the host side (`/proc/<pid>/{ns,root,status,net/dev}`). It costs nothing
measurable: launch 150 ms cold and 59 ms from a snapshot, the same as without
the jail.

**Known limits.**
- The VMM jail is not Firecracker's jailer: seen from the host, every
  Firecracker runs as the helper's uid (`gas-sandbox` in the installed
  services), so the VMMs share one account. A uid per VM needs the jailer,
  which needs root. Firecracker's default seccomp filters stay on in both
  cases.
- Results are still self-reported by the VM. They are marked
  `reported_by: "sandbox"`.
- The guest policy keeps `compatibility: best_effort`. Fail-closed behaviour comes
  from the canary probe and the degradation markers.
- No sockets, loopback included: the guest policy's `network: block` makes
  `connect` to `127.0.0.1` fail with `EPERM`, so a tool cannot start a local
  server and query it, even within one call.
- Leases of one session share one tool uid, so their calls run one at a time.
  Running them in parallel needs a uid per lease.
- A harness's terminal belongs to the sandbox's owner, the gateway's account.
  A developer whose uid differs (installed services) cannot attach directly.
  A client that attaches late gets the harness's modes and a redraw, not its
  scrollback.
- Per-call limits need a cgroup v2 the runner can write. The Firecracker guest
  has one; the container backend mounts it read-only, so there a call that
  carries limits is refused, and a platform with lease limits needs the
  Firecracker backend (or `GAS_LEASE_LIMITS=off`, outside production).
- No GPU. Firecracker has no PCI or GPU passthrough, so tools in the microVM cannot
  use ROCm (`/dev/kfd`, `/dev/dri`). GPU is not needed today. If it becomes needed,
  either run GPU calls in a container backend at a lower assurance level, or move
  to a microVM with VFIO passthrough (Cloud Hypervisor or QEMU).

## Services

A service is a server left running in the sandbox, such as a dev server,
which only the sandbox's owner reaches from the host. The control
operations are `start_service`, `stop_service` and `connect_service`
(`crates/sandbox-protocol/src/service.rs`).

- **Start.** `start_service` names the service (`[a-z0-9-]`, at most 64),
  the lease it serves, its argv and env, the AXIS policy it runs under
  (required; there is no default) and how long to wait for it (`ready_ms`,
  at most 120 s). A helper configured with a broker refuses a start without
  a receipt, which it redeems as `service.redeem` against a digest of the
  id, argv and env.
- **In the guest.** The runner starts it with `setpriv` as uid 10100 plus a
  slot (at most 4 at once), in group 10100, never the tool's or the
  harness's uid, so `stop_tools` after each call leaves it running and a
  tool cannot signal it. Its own directory is `/run/gas-services/<id>`
  (0700, AXIS's `{workspace}`, outside the workspace, so nothing in it is
  synced back); it runs from its lease, which group 10100 may read. It
  listens on the unix socket `$GAS_SERVICE_SOCKET` in that directory, and
  its policy decides what else it reaches. Its stdout and stderr go to
  `service.log` there; a start that sees no socket in time is stopped and
  refused as `service_not_ready` with the log's tail.
- **Connect.** After `connect_service`'s `ok` line, the control connection
  carries the service's bytes both ways, until the server's side ends.
  The helper dials the guest's vsock port 10243 (the local backend: a
  `service.sock` beside the runner's socket), which the runner binds at
  boot, before any tool runs. It accepts only the host, and only a hello
  with a digest of the runner's token, so a listener that is not the runner
  never learns the token. The OCI backend has no service port.
- **End.** `stop_service`, the sandbox's destroy and the runner's shutdown
  kill the service's uid. A session with a service running is not reaped as
  idle.

GAS's side is `open_service` (`GAS_SERVICE_PORTS=on`, `stack/README.md`):
the approval, the receipt, a port on 127.0.0.1 for the owner's browser, the
ledger rows, and the stop when its lease ends. Not here yet: TCP servers
(they need AXIS's loopback mode).

## Skill set

GAS's launcher can list a pinned, screened skill set in the model's system
prompt (`GAS_SKILLS`); the model reads a skill and runs its scripts with `run`.
For those calls to find the set in the VM, the firecracker backend takes the
same set and its pin:

```json
"backend": {
  "kind": "firecracker",
  "skills_source": "/opt/gas-skills",
  "skills_digest": "sha256:<the set's digest>"
}
```

- **The pin.** `sha256:` over one line per folder (`d <path>`) and one per
  file (`f <755|644> <sha256 of its bytes> <path>`), each ending in a newline,
  depth first with names in UTF-16 order, the root as `.`. A file counts as
  755 when any execute bit is set. This is the digest `GAS_SKILLS_DIGEST`
  pins.
- **At startup** the helper copies the set into `<state_dir>/sbx-skills/`:
  folders and regular files only, at most 128 files, 64 KiB each, 256 KiB in
  all, 6 folders deep. The copy, never the source, is packed into one
  `skills.ext4` (0644 files, 0755 scripts and folders) that every VM shares,
  like the harness drive. To change the set, change the pin and restart the
  helper.
- **A refused set.** A link, a device, a set past a limit, or a copy that does
  not hash to `skills_digest` is refused, not fatal: the helper starts and
  every VM boots without the drive. It logs why and reports it as
  `image.skills_refused`, so a launcher can leave the set out of the model's
  prompt or stop (GAS's launcher asks a person through its approver).
- **In the VM** the drive is `vde`, read-only (`is_read_only: true`), mounted
  `ro,nosuid,nodev` at `/skills` only when it has the `skills` label (with a
  view and no set, `vde` is the view). It is outside every lease directory, so a
  call reads it only where its lease's policy grants `/skills` (AXIS grants
  read and execute on read-only paths), and nothing a call writes reaches it.
  It is never exported or synced back.
- **On the handle, and from `describe`** (`describeHelper` in the client,
  before any sandbox exists): `image.skills_digest` is the set's digest, beside
  the kernel and rootfs digests, and `image.skills_refused` says why a helper
  configured with a set has none. A launcher checks the set before it lists
  it; the gateway checks each sandbox's handle against what the launch
  listed. Without `skills_source` there is no skills drive and neither field.
- Only the firecracker backend takes `skills_source`.

### The developer's skills

GAS's launcher can also list the developer's own skills (`GAS_DEVELOPER_SKILLS`),
which differ from one session to the next. A helper started with

```json
"backend": { "kind": "firecracker", "developer_skills": true }
```

builds the skills drive per sandbox instead of sharing one:

- **The request.** `create` may carry `developer_skills`: the set's `digest`
  (the pin above) and its `entries`, each folder (`{ "path", "dir": true }`)
  and each file with its text and whether it is executable. Paths are
  relative, name by name, with no `..`, `.`, empty name or `\`.
- **The drive.** The helper copies GAS's set (the startup copy, checked again
  against `skills_digest`) and writes the request's set under `.developer`,
  with the same limits, hashes what it wrote, and packs both into the
  sandbox's own `skills.ext4`, labelled `skills`, so the guest mounts it at
  `/skills` as before and the developer's set is at `/skills/.developer`.
  Every VM has the drive, empty with neither set; the view, when configured,
  comes after it. A snapshot clone opens its own drive, as it does its
  workspace.
- **A refused set.** A request set that does not hash to its digest, or
  breaks a limit, is left out, not fatal: the sandbox gets GAS's set alone and
  the handle says why in `image.developer_skills_refused`. Otherwise
  `image.developer_skills_digest` names what the drive holds. `describe`
  reports `image.developer_skills: true`, which GAS's launcher asks before it
  lists any.
- Neither the guest nor the runner changes: the drive is the same `vde`.

## Run it

Local, no KVM. The runner runs as a host process, which is **not isolated**. A
stand-in AXIS is used unless you set `AXIS_BIN`/`AXIS_POLICY`:

```bash
cargo test && (cd client && node --test)
bash scripts/e2e-local.sh
```

Firecracker (Halo, user in the `kvm` group):

```bash
bash guest/fetch-firecracker.sh                  # firecracker, checked against its pinned sha256 (+ a CI kernel without Landlock)
bash guest/build-kernel.sh                       # 6.18 guest kernel with Landlock, in a container
AXIS_DIR=<axis build dir> bash guest/build-rootfs.sh   # rootfs.ext4, prints sha256
bash scripts/e2e-firecracker.sh                  # checks + create/exec/export/destroy latency
```

`../platforms/halo/build_release.sh --microvm` runs the first three as CI
does, with AXIS's nightly release of the pinned commit (its output says
where; `ARTIFACTS` is its `microvm/`).

`e2e-firecracker.sh` builds `sandbox-helper` with cargo first; with
`HELPER_BIN_DIR=<dir>` it runs the one built there instead (a GAS release's
`target/release`, which `install_microvm.sh` tests that way).

If the probe reports `not_enforcing`, its `detail` carries AXIS's own error.
AXIS 0.3.5 needs Landlock ABI >= 3 (kernel >= 6.2); the Firecracker CI
kernels have no Landlock at all.

## Gateway integration

Opt-in with `SANDBOX_SOCKET=<helper control socket>`
(`../gateway/tool_plane/session_sandbox.js`). The broker still admits every
call, issues the receipt and picks the lease's policy; only the place a
command runs changes.

- **Receipts.** With `"broker": {"socket": "/run/gas-broker/helper.sock",
  "uid": <broker uid>}` in the helper config, every exec carries the broker's
  receipt (`receipt`, the run's command_id), and the helper redeems it on the
  broker's helper socket before it forwards the exec. The socket's peer must
  be the broker's uid; the broker answers for this sandbox's session, the
  lease directory the call runs in (`cwd`), and the sha256 of the policy text
  the call carries, once per receipt. The helper also sends the sha256 of the
  exact argv it is about to run (`argv_sha256`, `exec_digest`; the client's
  `execDigest`): a receipt bound to one command (Claude Code's own Bash under
  `GAS_NATIVE_FILE_TOOLS=staged`) redeems only for that argv
  (`command_mismatch` otherwise). Anything but yes refuses the call
  (`rejected`; the VM is not torn down). The handle reports `receipts: true`.
  `startHarness` is held to the same: the gateway asks the broker for a
  harness receipt (`commitHarnessStart`, under the session's live lease) and
  the helper redeems it (`harness.redeem`) against the sha256 of the argv,
  env, cwd and MCP config it is about to start, and of whether it starts on
  a terminal, not the terminal's size (`harness_digest`). A service start
  is held the same way: a service receipt (`commitServiceStart`, under a
  live lease with the catalog's `services` egress) that the helper redeems
  (`service.redeem`) against the sha256 of the service's id, argv and env
  (`service_digest`; the client's `serviceDigest`) and of the policy it runs
  under, which the lease must be entitled to. Without
  `broker`, execs, harness and service starts need no receipt
  (`platforms/halo/install_broker.sh`).
- **Per session.** One VM per agent session, booted on its first admitted
  `run` with an empty workspace (`empty_workspace`). Its workspace source is
  the state root (`<AUDIT_DB>.state/`), which the helper's `workspace_roots`
  must include. Other sessions' lease directories never enter the VM.
- **Helper under its own account** (`SANDBOX_TREE_BIN`, the helper binary;
  the installed services set it). The helper is never told the state root
  and cannot open it. The gateway packs a lease directory itself
  (`sandbox-helper tree pack`) and sends the tar (`import_archive`). At
  sync-back it fetches the VM's tar (`fetch_archive`) and applies it with
  `sandbox-helper tree unpack`: the same filter, applied in place, run as the
  gateway.
- **Per lease inside it.** A lease's first call imports its host directory
  (`<AUDIT_DB>.state/<lease_id>/`) into `/work/session/<lease_id>/`. Every
  call of that lease runs with that directory as `cwd`, so it is the lease's
  `{workspace}`, and under the lease's envelope policy, sent as text. A
  ReadOnly turn and an ExecuteLocal turn of one session therefore run in the
  same VM under different policies, and neither policy grants the other
  leases' directories. Every call carries a policy: if the lease's cannot be
  read, the pinned ReadOnly policy is sent, and with neither the call is
  refused. The guest's baked policy grants workspace writes and is never used.
- **Limits.** Where the platform pins lease limits
  (`platforms/halo/lease-limits.yaml`), each call also carries its lease's
  envelope's, and the runner applies them inside the VM, whose own size
  (`vcpus`, `mem_mib`) caps them further. The gateway's start gate sends them
  too, so a rootfs whose runner cannot apply them stops the gateway from
  starting.
- **Envelopes.** The broker delivers envelopes into the host `inbox/`. Before a
  call, the gateway pushes the lease's `inbox/` into the VM if it changed
  (`import`: regular files only; planted links in the VM are replaced, not
  followed).
- **Back to the host.** `sync_back` with `path: <lease_id>` replaces only that
  lease's host directory with the VM's (hostile-export filtering, applied in place so the lease directory stays).
  The host `inbox/` is kept, so a lease cannot forge its own deliveries.
  Default: every lease the session used, at session end; `SANDBOX_SYNC=each`
  after every call.
- **Release.** `lease_revoked`, `stale_epoch` and `unknown_lease` blocks sync
  the lease back on its next call and stop using its directory; the VM stays
  up for the session's other leases. Session end syncs every lease back and
  destroys the VM. A VM the helper lost (a call, or a turn's sync-back, finds
  it `not_found`) is released too (`sandbox_lost`): the next call boots a new one. A command already running is not interrupted.
  Each lease release is an `axis.sandbox_release` ledger event.
- **Behind the VM.** From a lease's first import until its directory comes
  back, `<state root>.in-sandbox/<lease_id>` says the host copy may lack what
  the VM wrote; an approver stop, which discards it, removes it too, and so
  does a first import that fails, before any command has run. It
  outlives the VM and the gateway: a lease still marked after its VM is gone
  runs nothing (`sandbox_lost`), on host AXIS too, and seeds no later turn (`source_lost`; that
  turn's calls are blocked, `workspace_not_seeded`). Removing the mark lets
  the next turn continue from the host copy (or one recovered from the
  helper's `export_root`) only while the lease is still active, or was
  retired at a turn boundary by the gateway that is running now. A lease
  that ended any other way, or before a gateway restart, seeds no later turn
  even without a mark (`source_not_active`; that turn's calls are blocked
  too): its files stay in its own directory under the state root, for an
  operator to recover by hand, and `AXIS_NEW_WORK` starts anew.
  `scripts/sync_loss_halo_probe.mjs` runs the lost turn and its recovery
  with the real helper; `scripts/sync_reexport_halo_probe.mjs` a turn whose
  sync-back gives up (`source_not_synced`) and the next turn that syncs it.
- **One call at a time.** Calls of a session run in order, in its one VM.
- **Fail closed.** A VM that cannot start, is `not_enforcing`, or was lost,
  and any other failure, returns an `AXIS:`-stamped refusal (exit 125), which
  the audit classifies as `outcome=sandbox_error` (`timeout` when the helper
  did not answer in time). Nothing falls back to host execution.

Each `axis.toolcall` that ran in a sandbox records its id, backend and
assurance. The kernel, rootfs, AXIS and policy digests in `bindInfo()` are
logged to stderr only.
