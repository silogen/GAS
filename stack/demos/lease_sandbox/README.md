<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Per-lease sandbox demos

Three demos of an admitted call running in its lease's own Firecracker
microVM (`../../isolation_sandbox/`) instead of host AXIS. The broker and the
ledger are the ones in this stack, unchanged.

The broker decides **whether** a call may run. The ledger records **that** it
ran. Neither sees **what the call did** to the host. The untrusted-test demo
is the case where that matters: an admitted call, a clean ledger row, and
marker files on the host.

| Demo | Script | Shows |
| --- | --- | --- |
| Revoke | `jev_microvm_poster.mjs` | revoke(Testing) destroys L103's microVM; L101 and L102 keep theirs |
| Blast radius | `blast_radius_demo.mjs` | the same hostile calls through host AXIS and the microVM: what reached the host workspace |
| Untrusted test | `untrusted_test_e2e.mjs` | the broker admits a test run; an untrusted test file misbehaves; the ledger says `allow` / `ok` on both paths |

## What these runs prove

**Revoke.** The broker decision of `../jev_broker_poster/` (same replay
input). Each lease's first step boots its own microVM (own guest kernel).
`revoke(Testing)` puts L103 in `DRAINING`; its next step is refused
(`admission=refuse`, `block_reason=lease_revoked`), nothing reaches the VM,
the connector releases the sandbox and its Firecracker process exits.
Investigation and parent continue in the same microVMs, with their state.

**Blast radius.** Five steps, from writing notes to planting `.envrc` and a
`leak -> /etc/shadow` symlink:

```
                     host AXIS            microVM
kernel               host kernel          guest kernel
/etc/hostname        host name            localhost.localdomain
host workspace       .envrc, leak,        notes.txt
afterwards           notes.txt
```

**Untrusted test.** L103 runs `python3 -m unittest discover -s tests` through
`handleRun` (broker, receipt, ledger), once per path. On import,
`tests/test_parse.py` probes outward and writes markers, then the test passes.

| Probe | host AXIS | microVM |
| --- | --- | --- |
| read `/etc/hostname` | host name | `localhost.localdomain` |
| connect to host sshd | blocked (AXIS) | blocked (AXIS) |
| open vsock to host | blocked (AXIS) | blocked (AXIS) |
| read the sandbox token | absent | blocked (AXIS) |
| write `.git/hooks/pre-commit`, `.envrc` | **on the host** | in the VM only; refused at sync-back |
| symlink to `/etc/shadow` | **on the host** | in the VM only; not copied at sync-back |
| ledger `axis.toolcall` | `allow`, `admit`, receipt, `outcome=ok` | same, plus `sandbox.id` |
| ledger `axis.sandbox_release` | none | `skipped`: `.git/hooks`, `.envrc` (refused), `leak` (Symlink) |

Read only the toolcall rows and the two runs look the same.

## Run

Needs `/dev/kvm` and the guest artifacts from `../../isolation_sandbox/`
(`firecracker`, `vmlinux`, `rootfs.ext4`). Blast radius and untrusted test
also need host AXIS for the comparison path. From `stack/`:

```bash
export ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4>
bash scripts/run_jev_microvm_poster.sh ./artifacts/jev-microvm

export AXIS_BIN=<axis binary> AXIS_POLICY=$PWD/platforms/halo/axis-policy-native.yaml
DEMO_SCRIPT=blast_radius_demo.mjs  bash scripts/run_jev_microvm_poster.sh ./artifacts/blast-radius
DEMO_SCRIPT=untrusted_test_e2e.mjs bash scripts/run_jev_microvm_poster.sh ./artifacts/untrusted-test
```

The runner builds and starts the helper, runs the script, then stops the
helper. `DEMO_PAUSE_MS=1500` paces the revoke and blast-radius demos for a
recording.

Bar: `jev-microvm poster: PASS`, then every line of `verdict` PASS for blast
radius and untrusted test (`verdict.json` in the output dir).

## Honest claims (say these on stage)

- Network and vsock are blocked by **AXIS** on both paths; the microVM does
  not add to that. What it adds: a guest kernel, a guest identity, and a
  workspace that is a **copy**, filtered at sync-back.
- Sync-back refuses `.git` hooks/config, `.envrc`, `.mcp.json`, `.mise.toml`
  and agent config dirs, and copies regular files only. Files outside those
  rules (a modified `parse.py`) do reach the host; review is still needed.
- Revoke is still a next-check: the VM is destroyed when the next step is
  refused, not mid-call.
- The test file and the planted files are inert: markers, not payloads. No
  VM escape or kernel exploit is attempted.
- The demos drive `LeaseSandboxPool` directly, without the connector's
  assurance check. The untrusted-test demo writes the `axis.sandbox_release`
  row; the revoke demo does not.
