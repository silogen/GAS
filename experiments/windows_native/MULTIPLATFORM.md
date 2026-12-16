<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Taking the GAS session sandbox to more platforms

Status: proposal, backed by the measurements in [README.md](README.md).

## Goal and constraint

One GAS that runs on Linux desktops and servers, on Windows through WSL2, and
on native Windows, with room for further VMMs (Xen through AXIS's VXN tier,
for example). The constraint: a change for one platform must not be able to
break another.

## What stays the same everywhere

The measurements ran one guest image, byte for byte, under three VMMs. That
is the design: everything security-relevant inside the VM is shared.

- **Guest image**: kernel, read-only rootfs, `sandbox-init`, `sandbox-runner`,
  AXIS. Built once on Linux, shipped as artifacts to every host.
- **Runner protocol**: newline-delimited JSON plus raw tar frames
  (`exec`, `import`, `export`, `shutdown`, and `start_harness` for the
  harness in the VM), the token drive and the enforcement hello. A host-side
  implementation in another language (the Go driver here) interoperated with
  the unmodified runner without changes, `start_harness` and the harness's
  terminal included.
- **Gateway**: tool plane, inference plane, ledger schema, policies. Almost
  all of it is plain JavaScript.
- **Host-side security logic in `sandbox-helper`**: import packing, the export
  filter, token minting, the enforcement checks. These stay in one shared,
  platform-independent module and are never re-implemented per platform.

## What varies per platform

| Concern | Linux | WSL2 | Native Windows (prototype, `ovmm/`) |
|---|---|---|---|
| VMM | Firecracker (KVM) | Firecracker (nested KVM) | OpenVMM (WHP), no admin rights |
| Snapshot restore | yes | yes | not used yet |
| VMM confinement | bubblewrap jail | bubblewrap jail | kill-on-close job object (lifetime only; no file-system confinement yet) |
| Host-guest transport | vsock via Firecracker UDS | same | OpenVMM hybrid vsock (AF_UNIX) |
| Control-socket caller auth | `SO_PEERCRED` uid | same | named pipe with an owner-only DACL; caller SID read from the client's token |
| Private files (0600/0700) | mode bits | mode bits | DACL on a per-user directory |
| Ledger SQLite driver | `better-sqlite3` | same | `better-sqlite3` 12.x (has a win32 prebuilt for Node 22; the lockfile's 9.6.0 does not) |
| Device metrics | `/proc`, `/sys` | partial | Windows performance counters (GPU engine, GPU memory, APU power), no admin |
| AXIS on the host | yes | yes | no, and not needed: commands run in the session microVM. Blocked in MXC: Windows 26x00.9278+, LPAC and a loopback proxy route under BaseContainer (ROCm/axis#53), open MXC issues for git, Node, Git Bash, PowerShell ([details](README.md#host-axis-on-native-windows)) |
| Graceful stop | SIGTERM | SIGTERM | console Ctrl+C (SIGINT); `kill`/`taskkill /F` skip the session end |
| Cost of a file create / delete | tens of µs | tens of µs | 1 to 4 ms with an endpoint filter on the file system |

WSL2 is the Linux build unchanged and needs no code of its own. The issues
found there were socket path length and a Firecracker vsock bug (items 5 and
10 below); both are fixed for every Linux host, not only WSL2.

## What native Windows adds to the shared host-side rules

The Windows prototype ported the export filter and found that a faithful
port is not enough on NTFS, which reads names differently from Linux:

- **Case**: NTFS ignores case, so `.GIT/hooks/post-checkout` from the guest
  is `.git/hooks/post-checkout` on the host. Refused-path checks must compare
  without case, and two archive entries differing only in case conflict.
- **Names NTFS reinterprets**: 8.3 short names (`GIT~1` resolves to `.git`
  once that exists), alternate data streams (`file:stream`), device names
  (`NUL`, `con.txt`, `COM1`), trailing dots and spaces. These are refused.
- **Junctions**: an unprivileged Windows user cannot create symlinks but can
  create junctions, so junctions are the links a Windows workspace holds.
  Import does not follow them; sync-back replaces one where the guest has an
  entry instead of writing through it.
- **No executable bit**: import marks a file executable when it starts with
  `#!`.

These rules belong in the shared module and should apply on every host, not
only Windows: the prototype's `hostfs` package does, and its tests run on
Linux and on NTFS. A Linux helper writing into a case-insensitive directory
(for example a WSL2 workspace under `/mnt/c`) needs them too, and the case
does arise. The Linux helper folds case but does not refuse the names NTFS
reinterprets: on `C:`, where 8.3 names are on by default, a sync-back entry
named `GIT~1` is written into `.git` (checked in November 2026). WSL is out
of product ([`stack/WINDOWS.md`](../../stack/WINDOWS.md)), so this is
recorded, not fixed.

## Structure in `sandbox-helper`

Three seams, each a trait with one implementation per platform, selected by
`cfg(target_os)` and the config's `backend.kind`:

- `Vmm`: prepare the per-session disks, launch, report capabilities
  (`snapshot`, `jail`, assurance level), destroy. Firecracker moves behind it
  first as a pure refactor, with today's Linux tests as the guard. OpenVMM is
  added second.
- `RunnerTransport`: give the helper a connected byte stream to the runner.
  Firecracker's `<uds>_<port>` listener and OpenVMM's `<base>_<port GUID>`
  listener are both AF_UNIX listeners with a different naming rule; a vchan
  transport for Xen would be a third.
- `PeerAuth`: who is calling on the control socket. Today a uid from
  `SO_PEERCRED`; on Windows the caller's SID.

The capability report goes into the sandbox handle and from there into the
ledger's `sandbox` block, so an auditor can see which VMM and which
confinement a tool call ran under. A platform that cannot meet a capability
the profile demands (for example `high_assurance` requiring a jailed VMM)
fails closed at startup, as the helper does today when bubblewrap is missing.

## Is AXIS inside the microVM the right nesting?

Yes. The data and the multi-platform goal both point the same way.

- **It costs nothing extra per call.** AXIS adds about 16 ms to every command
  on the host (Landlock, seccomp and network setup per `axis run`). A steady
  call inside the microVM costs the same 15 to 24 ms as host AXIS on Linux and
  WSL2, and 14 ms on native Windows. The VM adds startup and bulk-copy time,
  not per-call time.
- **It is the only enforcement point that ports.** On native Windows the
  guest is the only place AXIS can run. Keeping enforcement in the guest
  means every platform enforces with the same binary and the same policies,
  and the ledger means the same thing everywhere.
- **The two layers do different jobs.** The VM protects the host from
  everything in the session. AXIS works at a granularity the VM cannot:
  a policy per call (per lease, per subagent, per turn) inside one session VM,
  revocation between calls, and a canary check that makes the runner fail
  closed if enforcement is not actually working.
- **Defence in depth.** Reaching the host takes an AXIS escape and a VMM
  escape (plus the jail on Linux).

If the 16 ms ever matters, the lever is a long-lived AXIS supervisor in the
guest instead of one `axis run` per call; the nesting itself can stay.

What should not be nested: host AXIS around the VMM process. The VMM needs
KVM or WHP and its own sockets; the bubblewrap jail is the right tool there.

## Engineering items the measurements point to

1. **Bulk import over Firecracker vsock is slow**: 24 MB takes about 260 ms on
   Linux and 510 ms on WSL2, against 86 ms over OpenVMM's vsock. Most of it
   was the runner reading the whole archive into memory before unpacking.
   The runner now unpacks while the archive arrives (64 KiB chunks through a
   bounded queue): on WSL2 with Firecracker 1.17.0 a 23 MB import takes
   128 ms into a cold-booted VM and 265 ms into a snapshot clone, against
   286 and 536 ms before. Further options: attach the lease as a prepared
   block image (ext4 or erofs) instead of streaming a tar, or compress it.
2. **A fresh VM pays a cold page cache**: the first test run takes 1.6 to 2.5
   times the second. A snapshot template per toolchain, taken after warming
   its dependencies, removes most of it.
3. **Native startup**: copying the 256 MiB empty workspace image densely cost
   0.65 s per VM. A sparse copy (0.3 MB of it is data) brings startup p50 from
   1.64-1.78 s to 1.00-1.04 s. OpenVMM save/restore is the path to
   snapshot-speed starts.
4. **Under nested virtualization, touching fresh guest memory is what costs.**
   On WSL2 the first write to a guest page costs about 9 µs in a cold-booted
   VM and 12 to 14 µs in a snapshot clone (whose memory is a private mapping
   of the template's), against well under 1 µs once mapped. Writing 256 MB
   of new memory takes 0.7 s cold, 0.9 to 1.0 s in a clone, 0.1 s warm.
   Backing guest memory with transparent huge pages (Firecracker 1.17.0
   `huge_pages: "Transparent"`, helper option `huge_pages = "transparent"`)
   cuts cold-boot startup p50 from 471 to 309 ms and the first call of a
   SWE-bench session from 588 to 410 ms. Snapshot clones are loaded without
   huge pages, where they did not help. With huge pages and a lease import,
   a cold boot reaches its first result sooner than a snapshot clone on
   WSL2 (410 against 515 ms); for a session with no import the clone is
   still about 60 ms ahead. The earlier p95 tail of 1.8 s was not seen again
   once host memory was not exhausted.
5. **Socket paths**: AF_UNIX paths are limited to 108 bytes on Linux and on
   Windows. With a long `TMPDIR` on WSL2 every snapshot clone failed to start
   (the shorter-named template still booted). The Linux helper now binds and
   connects through `/proc/self/fd/<dir>/<name>`, so `state_dir` can be any
   length. On Windows the prototype refuses a VM directory that would not fit;
   OpenVMM takes the full path.
6. **Per-file cost on Windows**: with an endpoint filter installed, every file
   create, link, rename or delete costs 1 to 4 ms; reads and stats are cheap.
   Sync-back by whole-tree swap rewrites every file (759 files: 2.7 to 3.0 s).
   Writing only the files that differ ("in-place" sync-back, `hostfs.SyncInPlace`)
   takes 0.5 to 0.8 s when the session changed few files. It gives up the
   swap's all-or-nothing view for per-file atomic replacement; the archive is
   still checked completely before the host is touched.
7. **Build caches dominate what changes**: in the SWE-bench session, 187 of
   the 189 files that differ after the tests are Python bytecode caches.
   Sync-back no longer carries them: `__pycache__`, `*.pyc` and `*.pyo` are
   paths GAS never syncs (`stack/shared/refused_paths.js`), since host Python
   can run a `.pyc` instead of its source. A run that starts without
   bytecode is slower (about 2.0 s instead of 1.0 s here).
8. **Session end on Windows must fit the client's grace period**. The MCP
   SDK closes a stdio server's stdin, waits 2 s, then sends SIGTERM, which on
   Windows terminates at once. Any sync-back longer than that is cut off:
   no `axis.sandbox_release` row, and the VM is left running. The unified
   gateway has no such limit, but must be stopped with a console Ctrl+C.
9. **VMM child processes**: OpenVMM runs a worker process beside the VMM.
   Killing the VMM alone left the worker running with the VM's disks open,
   and a helper that crashed left its VMs running. The prototype starts each
   VM suspended inside a kill-on-close job object.
10. **Firecracker 1.13.1 corrupts vsock data** with guest kernels from 6.17
    (Firecracker issue 5485, fixed in 1.14.0): a read or write is duplicated
    when an error arrives on any iovec but the first. The guest kernel here
    is 6.18. On WSL2 it showed as sync-back archives with repeated 32 KiB
    blocks; in 40 back-to-back 23 MB exports with the host loaded, 33 failed
    on 1.13.1 and none on 1.17.0 (none in 80 more runs, and none unloaded).
    `guest/fetch-firecracker.sh` and `platforms/halo/versions.env` now pin
    1.17.0, after a rerun of the Linux end-to-end tests on bare metal; the
    timings above use 1.17.0 with the same kernel and an unchanged rootfs
    apart from the runner.
11. **The snapshot template is built before the control socket exists**:
    1.5 to 1.8 s normally, over 10 s when the host is short of memory.
    Anything waiting for a snapshot helper should wait for the socket for
    longer than that and stop waiting if the helper exits.

## Portability findings in the current code

Gateway unit tests under Node 22 on native Windows, with `better-sqlite3`
12.11.1 (its win32 prebuilt), with main merged: 847 of 880 pass, 19
skipped. Of the 14 failures, 11 are
tests that delete a SQLite file the test still has open (Windows refuses with
EBUSY; close first), 1 needs symlink privilege, 2 need `python3`.

- Fixed on this branch, without changing Linux behaviour: three tests compared
  paths as POSIX strings; one checked POSIX mode bits (now Linux only, since
  Windows relies on the directory's ACL); one bash-script demo is skipped on
  Windows.
- The launch scripts (`run_unified.sh`, `run_integration.sh`,
  `require_policy_digest.sh`, `claude_job.sh`) are bash. On Windows the
  gateway was started directly with `node`; the start-up digest check those
  scripts run has no Windows equivalent yet (the per-lease digest check in
  the gateway itself ran and passed).
- The GPU and power sampler reads `/proc` and `/sys` and does not start on
  Windows; Windows performance counters provide the same quantities.
- Claude Code 2.1.220 connects MCP servers in the background in `-p` mode;
  without `MCP_CONNECTION_NONBLOCKING=false` the first turn can start before
  the `run` tool exists.

The rest of the product code ran unchanged: tool plane, inference plane,
envelope classification, lease lineage, the ledger, and the
`isolation_sandbox` client, which connects to a named pipe through the same
`net.createConnection` call.

## Keeping platforms from breaking each other

- Platform code lives only behind the three helper traits and a few
  `process.platform` guards in the gateway. Shared code must build and test on
  every target.
- **CI matrix**: Linux runs everything, including the Firecracker end-to-end
  test on a KVM runner. Windows runs the gateway unit tests and
  `cargo check`/`cargo test` for the shared helper crates, and, on a runner
  with WHP, the OpenVMM end-to-end test. A change anywhere runs every job.
- **One conformance suite for every backend**: the runner-protocol and
  helper contract tests (create, enforcement hello, exec under policy, import,
  export filter, sync-back, destroy, fail-closed cases) are written once and
  run against each `Vmm` implementation.
- **Same artifacts everywhere**: the guest image is built once and its hashes
  are checked by every backend at launch, so a platform cannot drift to a
  different guest.

## Suggested order

1. Socket-path validation and the test portability fixes (this branch).
2. Refactor Firecracker behind `Vmm` / `RunnerTransport` / `PeerAuth`; Linux
   tests must stay green with no behaviour change.
3. Ledger driver interface (`better-sqlite3` and `node:sqlite`).
4. OpenVMM backend in the helper for `cfg(windows)`, with Windows caller
   authentication and ACL-protected state, plus the Windows CI jobs. The Go
   prototype in `ovmm/` is the reference for what this needs (named pipe,
   peer SID, job objects, NTFS name rules, in-place sync-back), not a
   second helper to maintain.
5. Performance: lease as a block image, warmed templates, OpenVMM
   save/restore.
6. Xen through AXIS's VXN tier, once a dedicated Windows test machine is
   available.
