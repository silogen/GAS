<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Isolation sandbox

One isolated sandbox per lease, booted on the lease's first tool call and kept
warm, so every later call runs inside it without paying a boot. The default backend is a
Firecracker microVM; containers (runc) are supported where KVM is not (see
[Backends and profiles](#backends-and-profiles)). AXIS still wraps
every call inside the sandbox.

```
host (trusted)                                    microVM per lease (untrusted)
┌──────────────────────────────┐                 ┌──────────────────────────────────┐
│ axis_mcp_connector           │                 │ sandbox-init (PID 1, then exec)  │
│   decides: lease, admission, │                 │ sandbox-runner                   │
│   audit                      │                 │   setpriv uid 10001 →            │
│        │ client/             │                 │   axis run --policy <fixed> →    │
│        ▼ isolation_sandbox.js│                 │   tool process                   │
│ sandbox-helper  ─────────────┼── vsock only ──▶│ /work/session  (own ext4 disk)   │
│   executes: create, exec,    │                 │ rootfs read-only, no NIC         │
│   export, destroy            │                 └──────────────────────────────────┘
│ firecracker (VMM)            │
└──────────────────────────────┘
```

The connector decides, the helper executes, the runner and AXIS contain.
Neither the helper nor the runner evaluates a lease or a policy.

## Components

| Component | Runs | Does | Does not |
|---|---|---|---|
| `client/isolation_sandbox.js` | in the connector | `createSessionSandbox`, `exec`, `bindInfo`, `importPath`, `syncBack`, `exportWorkspace`, `close`; `exec` returns the same shape as `runInSandbox` | write audit events (the connector does) |
| `sandbox-helper` | host, as the desk user | identifies callers by kernel uid (`SO_PEERCRED`); boots one VM per `create`; forwards calls; reaps idle and orphaned VMs; verifies kernel/rootfs sha256 | read leases, choose policies, trust anything the VM says |
| `sandbox-runner` | inside the VM | probes AXIS, authenticates with a one-time token, runs each call as `setpriv … axis run --policy <fixed> -- argv`, kills every tool process when the call ends, streams exports | accept a policy, image, or uid from a request |
| `guest/` | build time | rootfs (runner, AXIS, fixed policy, canary), `sandbox-init`, kernel requirements | contain secrets or network tools |

## What a sandbox costs

Firecracker on Halo (Ryzen AI Max+ 395, 2 vCPU / 1 GiB, AXIS 0.3.5 enforcing):

| Step | When | p50 |
|---|---|---|
| create | once per lease | ≈145 ms (boot + AXIS probe); ≈55 ms restored from the snapshot template |
| exec | every tool call | ≈15–18 ms (host AXIS per call: ≈16–21 ms) |
| import / sync_back | new envelope / release | ≈3 ms each for a small tree |
| destroy | once | ≈55 ms |

A fresh VM per call costs ≈410 ms on the same box. Full comparison:
`../../experiments/latency_bench/RESULTS.md`. Against host AXIS and
per-session containers on real session shapes, with a hostile-call probe:
`../../experiments/session_replay/REPORT.md`.

Demos (`../demos/lease_sandbox/`): revoking L103 destroys its microVM while
L101/L102 keep theirs; the same hostile calls through host AXIS and through
L103's microVM, and what reached the host; the broker admitting a test run
whose untrusted test file plants markers, with both ledgers read back.

**Snapshot template** (on by default; `"snapshot_template": false` boots
every sandbox instead). At startup the helper boots one template VM, waits for
its AXIS probe, and takes a full snapshot (≈1 s, once); if that fails, the
helper does not start. Every sandbox is then restored from it. Each clone
still has its own VMM, its own workspace and token drives, and private
copy-on-write memory. What differs from a cold boot:
- The probe result is the template's, not re-run per clone.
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

Every sandbox handle carries `backend` and `assurance`, and the connector
records both in the ledger (`axis.toolcall.sandbox`, `axis.sandbox_release`).

On Halo, through the connector's `LeaseSandboxPool` on SWE-bench session
shapes: Firecracker restored from a snapshot launches in 57 ms, +0.1 ms per
call vs host AXIS, 0/11 hostile probes exposed; the oci backend launches in
167 ms, +2.8 ms per call, 1/11 exposed (the shared kernel).
[`../../experiments/session_replay/REPORT.md`](../../experiments/session_replay/REPORT.md).

**Profiles.** `"profile"` in the helper config:
- `high_assurance` (the default): only `firecracker`. A config naming another
  backend is rejected. If Firecracker cannot start (no `/dev/kvm`, bad
  artifacts), the helper exits instead of falling back.
- `standard`: any backend. `"kind": "auto"` takes the first candidate in
  `prefer` that starts on this host. The recommended order is Firecracker,
  then container: [`helper.standard.example.json`](helper.standard.example.json).

The connector has its own profile. With `SANDBOX_PROFILE=high_assurance` it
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

- **Only one way in.** The VM has no network interface. Its only channel is a
  vsock that Firecracker forwards to a Unix socket in a 0700 directory. The helper
  accepts exactly one connection, then deletes the listener.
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
  go through a symlink.
- **Env allowlist.** A request may set only allowlisted variables (`TERM`,
  `LANG`, `GIT_AUTHOR_*`, …). `LD_*`, `GCONV_PATH` and `BASH_ENV` can never
  reach a tool.
- **No host mount.** The workspace is copied into a per-sandbox ext4 disk with
  `mkfs.ext4 -d`, which keeps symlinks as symlinks and never follows them. The VM
  cannot write to any host path.
- **Hostile export.** An export lands in a fresh directory, never in the source
  tree. Only regular files and directories are written, so links and device nodes
  are skipped and `..` paths are refused. Files that make host tools run
  commands are refused, at any depth:
  - in a `.git` directory, everything but objects, refs, logs, the index and
    HEAD-like files (so no hooks, config, `info`, `commondir`, modules or
    worktrees), and a `.git` *file* (a `gitdir:` redirect);
  - `.envrc` (direnv) and `.mise.toml`;
  - agent configs: `.claude/`, `.cursor/`, `.codex/`, `.gemini/`, `.mcp.json`;
  - `.devcontainer/`, `.vscode/tasks.json` and `.vscode/launch.json`.

  At sync-back the host lease workspace keeps its own copies of these (its
  `.git/config`, hooks, `.envrc`), unless the sandbox removed the directory
  that held them. The sandbox can neither change nor add them.
  Entries a hostile archive makes conflict (a duplicate name, a file where a
  directory is expected) are skipped. Everything skipped is listed in the
  result. A sync-back that fails leaves the host tree as it was.
- **Ownership.** A sandbox belongs to the uid that created it. Any other uid gets
  `not_found`. The workspace source must be below `workspace_roots` and owned by
  the caller.
- **No leaks.** Idle sandboxes are destroyed after `idle_timeout_ms`. On startup the
  helper kills VMs left over from a previous run and deletes their state.

**VMM jail** (firecracker backend, on by default; `"jail": {"bwrap": <path>}`
if bubblewrap is not at `/usr/bin/bwrap`, `"jail": {"enabled": false}` to turn
it off, which the helper logs as a warning). With the jail on and no
bubblewrap, the helper refuses to start. Firecracker's own jailer needs root,
so the helper uses bubblewrap instead. Each Firecracker process gets fresh user, mount, pid,
network, ipc, uts and cgroup namespaces, no capabilities, `no_new_privs`, an
empty environment, and a read-only root holding only its binary, kernel,
rootfs and `/dev/kvm`, plus its own sandbox dir (and the snapshot template,
read-only). A guest that escapes into the VMM then sees no desk-user files
but that sandbox's own, and has only a loopback interface. Checked on Halo from
the host side (`/proc/<pid>/{ns,root,status,net/dev}`). It costs nothing
measurable: launch 150 ms cold and 59 ms from a snapshot, the same as without
the jail (`../../experiments/session_replay/REPORT.md`).

**Known limits.**
- The VMM jail is not Firecracker's jailer: seen from the host, Firecracker
  still runs as the desk user's uid. Once the helper runs as a root service,
  switch to the jailer for a dedicated uid per VM. Firecracker's default
  seccomp filters stay on in both cases.
- Results are still self-reported by the VM. They are marked
  `reported_by: "sandbox"`.
- The guest policy keeps `compatibility: best_effort`. Fail-closed behaviour comes
  from the canary probe and the degradation markers.
- No sockets, loopback included: the guest policy's `network: block` makes
  `connect` to `127.0.0.1` fail with `EPERM`, so a tool cannot start a local
  server and query it, even within one call.
- No GPU. Firecracker has no PCI or GPU passthrough, so tools in the microVM cannot
  use ROCm (`/dev/kfd`, `/dev/dri`). GPU is not needed today. If it becomes needed,
  either run GPU calls in a container backend at a lower assurance level, or move
  to a microVM with VFIO passthrough (Cloud Hypervisor or QEMU).

## Run it

Local, no KVM. The runner runs as a host process, which is **not isolated**. A
stand-in AXIS is used unless you set `AXIS_BIN`/`AXIS_POLICY`:

```bash
cargo test && (cd client && node --test)
bash scripts/e2e-local.sh
```

Firecracker (Halo, user in the `kvm` group):

```bash
bash guest/fetch-firecracker.sh                  # firecracker (+ a CI kernel without Landlock)
bash guest/build-kernel.sh                       # 6.18 guest kernel with Landlock, in a container
AXIS_DIR=<axis build dir> bash guest/build-rootfs.sh   # rootfs.ext4, prints sha256
bash scripts/e2e-firecracker.sh                  # checks + create/exec/export/destroy latency
```

If the probe reports `not_enforcing`, its `detail` carries AXIS's own error.
AXIS 0.3.5 needs Landlock ABI >= 3 (kernel >= 6.2); the Firecracker CI
kernels have no Landlock at all.

## Connector integration

Opt-in with `SANDBOX_SOCKET=<helper control socket>`
(`../axis_mcp_connector/src/lease_sandbox.js`). The broker still admits every
call and issues the receipt; only the place a command runs changes.

- **Per lease.** One VM per `lease_id`, booted on the lease's first admitted
  `run` from a copy of the host lease workspace (`<AUDIT_DB>.state/<lease_id>/`).
  The helper's `workspace_roots` must include that state root.
- **Envelopes.** The broker delivers envelopes into the host `inbox/`. Before a
  call, the connector pushes `inbox/` into the VM if it changed (`import`:
  regular files only; planted links in the VM are replaced, not followed).
- **Back to the host.** `sync_back` replaces the host lease workspace with the
  VM's (hostile-export filtering, two renames). The host `inbox/` is kept, so a
  lease cannot forge its own deliveries. Default: at release; `SANDBOX_SYNC=each`
  after every call.
- **Release.** `lease_revoked`, `stale_epoch` and `unknown_lease` blocks release
  the lease's VM on its next call; session end releases all. A VM the helper
  lost is released too (`sandbox_lost`), still trying sync-back. A command
  already running is not interrupted. Each release is an `axis.sandbox_release`
  ledger event.
- **One call at a time.** Calls of one lease run in order, in its one VM.
- **Fail closed.** A VM that cannot start, is `not_enforcing`, or was lost,
  and any other failure, returns an `AXIS:`-stamped refusal (exit 125), which
  the audit classifies as `outcome=sandbox_error` (`timeout` when the helper
  did not answer in time). Nothing falls back to host execution.

Each `axis.toolcall` that ran in a sandbox records its id, backend and
assurance. The kernel, rootfs, AXIS and policy digests in `bindInfo()` are
logged to stderr only.
