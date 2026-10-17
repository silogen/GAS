# GAS session sandbox on Windows: feasibility measurements

Can the GAS session microVM (one Linux VM per agent session, AXIS enforcing
inside it) run on Windows, and what does it cost per session and per tool
call? Two ways in:

- **WSL2**: the Linux stack unchanged, Firecracker on KVM nested inside the
  WSL2 utility VM.
- **Native Windows**: the same guest (kernel, rootfs, `sandbox-runner`, AXIS)
  booted by [OpenVMM](https://github.com/microsoft/openvmm) on the Windows
  Hypervisor Platform (WHP). No nested virtualization, no administrator rights.

WSL2 and native Windows boot the same guest image, byte for byte (kernel,
`rootfs.ext4`, AXIS 0.3.5); only the VMM and the host-to-guest transport
differ. The Linux reference used its own build of the same guest sources.

`ovmm_replay/` is the native driver. It stands in for `sandbox-helper`'s VMM
and transport only: it boots the VM, checks the runner's hello (token, AXIS
probed, canary blocked, nothing degraded), and speaks the runner protocol over
OpenVMM's hybrid vsock (an AF_UNIX socket on Windows). It does not implement
the helper's export filter and never writes an export to disk, so it is a
measurement tool, not a helper.

## Results

Same session-shape trace as `../session_replay` (20 SWE-bench session shapes,
388 tool calls, 4 sessions at a time, 2 vCPUs and 1 GiB per VM, median of 3
runs, 0 errors in every arm). WSL2 and native Windows ran on the same laptop
(Ryzen 7 PRO 7840U); the Linux reference is a Strix Halo desktop.

| Arm | Startup p50 / p95 | First call p50 | Steady call p50 / p95 | Session end p50 |
|---|---|---|---|---|
| Linux, host AXIS (no VM) | — | 15.5 ms | 15.8 / 19.1 ms | — |
| Linux, Firecracker cold | 248 / 312 ms | 19.8 ms | 15.6 / 17.7 ms | 2.4 ms |
| Linux, Firecracker snapshot | 52 / 59 ms | 36.8 ms | 15.6 / 18.9 ms | 2.2 ms |
| WSL2, host AXIS (no VM) | — | 20.4 ms | 20.6 / 23.2 ms | — |
| WSL2, Firecracker cold | 499 / 1837 ms | 31.4 ms | 21.7 / 30.8 ms | 8.4 ms |
| WSL2, Firecracker snapshot | 175 / 208 ms | 115 ms | 23.5 / 31.5 ms | 8.1 ms |
| Native, OpenVMM (no snapshot) | 1735 / 1840 ms | 31.3 ms | 14.2 / 27.2 ms | 1.9 ms |

Native startup is 643 ms of disk preparation (copying a 256 MiB empty
workspace image per session) plus 1.10 s from process start to the runner's
hello. Native Windows has no host AXIS arm: AXIS's Windows backend does not
launch user commands yet, so on native Windows the guest is the only place
AXIS can enforce.

### One real SWE-bench session

`pallets__flask-5014` with the gold patch: import the repository (24 MB,
774 files) as the lease, apply the patch, run `tests/test_blueprints.py`
twice, five small `git status` calls, then sync the lease back and grade it
on the host with the instance's FAIL_TO_PASS and PASS_TO_PASS tests. Medians
of 5 sessions per arm; every session resolved.

| Arm | VM ready | First call (create + import) | Tests, cold / warm | Small call | Sync-back |
|---|---|---|---|---|---|
| Linux, host AXIS | — | 30 ms | 513 / 303 ms | 25 ms | — |
| Linux, Firecracker cold | ~250 ms | 458 ms | 634 / 334 ms | 23 ms | 93 ms |
| Linux, Firecracker snapshot | 55 ms | 295 ms | 659 / 242 ms | 22 ms | 66 ms |
| WSL2, host AXIS | — | 44 ms | 396 / 388 ms | 27 ms | — |
| WSL2, Firecracker cold | 400 ms | 748 ms | 1008 / 422 ms | 21 ms | 201 ms |
| WSL2, Firecracker snapshot | 147 ms | 776 ms | 1115 / 398 ms | 29 ms | 237 ms |
| Native, OpenVMM | 1533 ms | 115 ms (import 86 ms) | 951 / 402 ms | 16 ms | 98 ms (export only) |

Through the helper, the 24 MB import alone takes about 260 ms on Linux and
510 ms on WSL2 (Firecracker vsock); the same tar over OpenVMM's vsock takes
86 ms. The first test run in a fresh VM is slow because nothing is in the
guest page cache and Python compiles every module; the second run is as fast
as on the host.

### AXIS cost per call

`bash -c true` against `axis run --policy <p> -- bash -c true`, 100 runs:

| Host | bare p50 | AXIS p50 | AXIS adds |
|---|---|---|---|
| Strix Halo, Linux | 4.3 ms | 20.6 ms | ~16 ms |
| Laptop, WSL2 | 2.8 ms | 20.1 ms | ~17 ms |

A steady tool call inside the microVM costs about the same as host AXIS on
every platform: the call is dominated by AXIS setting up its sandbox, and the
VM boundary adds 0 to 6 ms.

## Running it

Build on any machine with Go 1.22 or later:

```bash
cd ovmm_replay
GOOS=windows GOARCH=amd64 go build -o ovmm-replay.exe .
```

Put these in one Windows directory: `openvmm.exe`, the guest kernel as
`vmlinux-6.18`, the GAS `rootfs.ext4`, an empty ext4 `workspace.ext4`,
`../session_replay/inputs/trace.jsonl` and an AXIS policy. Then, from
PowerShell in that directory:

```powershell
.\ovmm-replay.exe -dir . -trace trace.jsonl -policy axis-policy-execlocal.yaml -concurrency 4 -run 1 -out run1.json
```

For the SWE-bench session, add a tar holding `flask/` (the instance's
repository with its dependencies in `flask/.deps`) and `run_tests.sh`:

```powershell
.\ovmm-replay.exe -dir . -policy axis-swebench.yaml -swebench flask_ws.tar -patch gold.patch -reps 5
```

Keep the directory path short: AF_UNIX paths are limited to 108 bytes on
Windows too, and OpenVMM appends a 45-byte port suffix to the vsock path.
