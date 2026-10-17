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
  (`exec`, `import`, `export`, `shutdown`), the token drive and the enforcement
  hello. A host-side implementation in another language (the Go driver here)
  interoperated with the unmodified runner without changes.
- **Gateway**: tool plane, inference plane, ledger schema, policies. Almost
  all of it is plain JavaScript.
- **Host-side security logic in `sandbox-helper`**: import packing, the export
  filter, token minting, the enforcement checks. These stay in one shared,
  platform-independent module and are never re-implemented per platform.

## What varies per platform

| Concern | Linux | WSL2 | Native Windows |
|---|---|---|---|
| VMM | Firecracker (KVM) | Firecracker (nested KVM) | OpenVMM (WHP) |
| Snapshot restore | yes | yes | not used yet |
| VMM confinement | bubblewrap jail | bubblewrap jail | none yet (job object / AppContainer to evaluate) |
| Host-guest transport | vsock via Firecracker UDS | same | OpenVMM hybrid vsock (AF_UNIX) |
| Control-socket caller auth | `SO_PEERCRED` uid | same | named pipe or AF_UNIX with a per-user ACL; caller SID |
| Private files (0600/0700) | mode bits | mode bits | DACL on a per-user directory |
| Ledger SQLite driver | `better-sqlite3` | same | needs a win32 binary, or `node:sqlite` |
| Device metrics | `/proc`, `/sys` | partial | Windows counters, or none |
| AXIS on the host | yes | yes | no (Windows backend does not launch commands yet) |

WSL2 is the Linux build unchanged; the only issue found there was socket path
length (below). It needs no code of its own.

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
   Linux and 510 ms on WSL2, against 86 ms over OpenVMM's vsock. Options:
   attach the lease as a prepared block image (ext4 or erofs) instead of
   streaming a tar, or compress the tar.
2. **A fresh VM pays a cold page cache**: the first test run takes 1.6 to 2.5
   times the second. A snapshot template per toolchain, taken after warming
   its dependencies, removes most of it.
3. **Native startup is 1.7 s**: 643 ms of it is copying a 256 MiB empty
   workspace image. A sparse image or a differencing disk removes that;
   OpenVMM save/restore is the path to snapshot-speed starts.
4. **WSL2 cold boots have a long tail** under concurrency (p95 1.8 s, nested
   virtualization). Use snapshot restore there by default.
5. **Socket paths**: AF_UNIX paths are limited to 108 bytes on Linux and on
   Windows. A long `TMPDIR` made sessions fail at their first boot with an
   opaque error. The helper now rejects a `state_dir` that cannot hold its
   sockets at startup, with a message that names the limit.

## Portability findings in the current code

Running the gateway's unit tests under Node 22 on native Windows (no native
modules installed): 245 pass, 38 fail, 4 skipped.

- 37 failures are one cause: the ledger (`shared/sqlite_sink.js`) imports
  `better-sqlite3`, a native module. Either ship its win32 binary, or put the
  ledger behind a small driver interface with `node:sqlite` as the second
  implementation.
- 1 failure is a fixture the test copy did not include.
- Fixed on this branch, without changing Linux behaviour: three tests compared
  paths as POSIX strings; one checked POSIX mode bits (now Linux only, since
  Windows relies on the directory's ACL); one bash-script demo is skipped on
  Windows.

The product code under test was portable apart from SQLite: trace-state
paths already use `os.tmpdir()`, and the GPU sampler works against a fixture
tree on Windows.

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
   authentication and ACL-protected state, plus the Windows CI jobs.
5. Performance: lease as a block image, warmed templates, OpenVMM
   save/restore.
6. Xen through AXIS's VXN tier, once a dedicated Windows test machine is
   available.
