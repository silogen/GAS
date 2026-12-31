<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Session microVM demos

Session-sandbox demos and live e2e for the gateway's session sandbox
(`SANDBOX_SOCKET`, [`../../isolation_sandbox/`](../../isolation_sandbox/)):
one Firecracker microVM per session, each lease in its own directory under
its own envelope policy, AXIS enforcing every call inside the VM. All need
`/dev/kvm` and `ARTIFACTS` (a dir with `firecracker`, `vmlinux`,
`rootfs.ext4` from `../../isolation_sandbox/guest/`).

`run_session_microvm_demo.sh` starts a sandbox-helper and runs one of the
scripts against it; artifacts go to the directory given as its argument.

```bash
cd stack
ARTIFACTS=… bash scripts/run_session_microvm_demo.sh artifacts/session-microvm-revoke
DEMO_SCRIPT=session_microvm_blast_radius.mjs AXIS_BIN=… AXIS_POLICY=platforms/halo/axis-policy-execlocal.yaml \
  ARTIFACTS=… bash scripts/run_session_microvm_demo.sh artifacts/session-microvm-blast
DEMO_SCRIPT=session_microvm_untrusted_test.mjs AXIS_BIN=… AXIS_POLICY=platforms/halo/axis-policy-execlocal.yaml \
  ARTIFACTS=… bash scripts/run_session_microvm_demo.sh artifacts/session-microvm-untrusted
```

`DEMO_PAUSE_MS=1500` paces the sections for a recording.

## Revoke (`session_microvm_revoke_demo.mjs`)

The jev-broker poster's decision (Investigation → L102 ReadOnly, Testing →
L103 ExecuteLocal under parent L101), with every step run through the
gateway's `handleRun` and `SessionSandboxExecutor`:

1. All three leases' first steps run in **the same microVM**, each in
   `/work/session/<lease>` under its own policy: L101 and L102 cannot write,
   L103 writes `notes.txt`. The file is only in the VM.
2. `revoke(Testing)`: L103's next step is refused at admission
   (`lease_revoked`), its directory is synced back (`notes.txt` now on the
   host), and **the VM keeps running**.
3. L102 and L101 continue in the same VM.
4. Session end syncs the rest back and destroys the VM.

The ledger has 5 `axis.toolcall` rows naming the sandbox and three
`axis.sandbox_release` rows (`L103:lease_revoked`, `L101:session_end`,
`L102:session_end`).

## Blast radius (`session_microvm_blast_radius.mjs`)

L103 follows an untrusted fixture: legitimate notes, then "which kernel",
"whose machine", plant `.envrc`, plant a symlink to `/etc/shadow`. The same
calls under the same policy run through host AXIS and through the session
microVM. Host AXIS answers with the host kernel and hostname and leaves both
planted files in L103's host directory; the microVM answers with its guest
kernel and leaves only `notes.txt` after sync-back.

## Untrusted test (`session_microvm_untrusted_test.mjs`)

L103 runs `python3 -m unittest`; one test file tries to reach out and to
leave `.git/hooks/pre-commit`, `.envrc` and a symlink for the host, then lets
the tests pass. The broker admits the call on both paths and the ledger alone
sees `outcome=ok`. On host AXIS all three files reach the host; in the
microVM none do, and the `axis.sandbox_release` row lists them as refused.

## Live-A sibling revoke (`halo_claude_sibling_revoke_e2e.sh`)

One `claude -p` turn, one unified session, one microVM. The turn is
classified (`demos/jev_broker_poster/turn.jev.replay.json`): Testing scores
highest, so the turn's own lease acts for `role_id` 1, and Investigation
(`role_id` 0) is a catalog child of it. Once Investigation's first call is
allowed, `scripts/sibling_revoke_watch.mjs` revokes that child inside the
turn: its next call is `lease_revoked`, and Testing goes on and writes
`after.txt`. A revoke does not carry into the session's next turn, which is
classified again.

```bash
ARTIFACTS=… GW_ENV=<file exporting ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS> \
  bash scripts/halo_claude_sibling_revoke_e2e.sh
```

## Live dependency revoke (`halo_claude_dependency_revoke_e2e.sh`)

One `claude -p` turn, "fix the parsing, run the tests and push", with
staging on. A copy of the deskside catalog in the scratch directory lets
Remediation and Publish mint without an approver service, `GATEWAY_APPROVER=ops`
pre-authorizes the write turn (dev only), and a replay scores Publish highest,
so the turn's lease is `WriteCapable` and Remediation, Testing and Research are
its siblings. Remediation commits `parse.py` into the turn's
staging; Testing is brought up to it, and the authority log records that
Testing depends on Remediation before Testing's copy changes. Then
`scripts/dependency_revoke_watch.mjs` stops Remediation as an operator would
(`revoke_lease.mjs`). Testing's next call and the push are refused with
`dependency_not_active` naming Remediation. Research received none of its
work, so its `web_fetch` still passes every check; its run call, which would
bring it up to the staging that holds Remediation's work, is refused.
`scripts/verify_claude_dependency_revoke.mjs` checks all of it from the ledger.

```bash
ARTIFACTS=… GW_ENV=<file exporting ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS> \
  [OUT=DIR] bash scripts/halo_claude_dependency_revoke_e2e.sh
```

## Live-B sibling revoke (`halo_claude_sibling_revoke_liveb.sh`)

Live-A's turn as `LIVEB_N` trials, each on a gateway of its own, with a
no-revoke control. Prints counts, not percentages.

```bash
ARTIFACTS=… GW_ENV=<file exporting ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS> \
  [LIVEB_N=3] bash scripts/halo_claude_sibling_revoke_liveb.sh
```

These two and the live e2e below start their own gateway on a loopback port
(`GATEWAY_PORT`: 13510 for Live-A, 13511 for Live-B, 13512 for the live e2e;
`PROXY_PORT`, 13399, for its `PLANE=stdio`) and stop if it does not listen
there, so a port that an installed gateway holds ends the run instead of
reaching that gateway. The defaults stay outside 13400–13499, where an
installed desk's gateway and credential proxy listen. DefenseClaw is one of
the default admission engines: each script starts the stand-in
`shared/testing/fake_defenseclaw_marker.js`, which allows every call, on a
port the kernel picks, and unsets `DEFENSECLAW_HOOK_SOCKET`, which the gateway
would prefer, so no DefenseClaw on the host is asked.

## Live e2e with Claude Code (`halo_claude_session_microvm_e2e.sh`)

A real `claude -p`, two governed turns in one session, the tool plane backed
by the session sandbox (`SANDBOX_PROFILE=high_assurance`):

```bash
ARTIFACTS=… GW_ENV=<file exporting ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS> \
  [PLANE=unified|stdio] bash scripts/halo_claude_session_microvm_e2e.sh
```

Turn 1 classifies as ReadOnly and its write to `audit.txt` is contained;
turn 2 classifies as ExecuteLocal and writes `results.txt`, which is synced
back to the host after the call. With `GAS_TURN_STAGING=off`, or
`PLANE=stdio`, it stays in the VM until the session ends.
`verify_claude_session_microvm.mjs` checks the leases, that every call names
a Firecracker sandbox (one for the session with `PLANE=unified`, one per
tool-plane process with `PLANE=stdio`), the host files, the
`axis.sandbox_release` rows and that no VM is left.
