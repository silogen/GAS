---
name: gas-local-checks
description: Run, on your own machine, the checks GAS's CI runs on a pull request - the gateway's Node tests, the session-sandbox client, the red team and admission-corpus A/B against the base, the Rust crates with clippy, the Python suites, the blocking lint tier and the Windows release pin - and read what a failure means. Use before pushing a change to GAS, when a CI job is red, or to choose which checks a change needs. Not for the end-to-end developer journey on a KVM host (see gas-developer-e2e).
---

<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# GAS's CI checks, run locally

`.github/workflows/ci.yml` is the source of truth: when it and this skill differ, it wins, and this skill
should be fixed in the same pull request. `ci-gate` is the one required check, and it passes only when every
job it lists passes or is skipped. `redteam-gate.yml` gives the red team's verdict on a pull request.

Run from the repository root unless a step says otherwise.

## Which checks a change needs

| You changed | Run |
|---|---|
| `stack/` JavaScript (gateway, shared, broker, approver, platforms) | Node tests; red team A/B |
| Admission rules or `tests/admission/` | Node tests; admission A/B |
| `stack/isolation_sandbox/` Rust | Rust; red team A/B; the Windows pin, when the change touches what the Windows release is built from |
| `stack/isolation_sandbox/client/` | session-sandbox client tests |
| Shell scripts | shellcheck, blocking tier |
| Python | ruff, blocking tier; the Python suites if you touched them |
| `redteam/` | red team A/B, and its own tests |

When in doubt, run them all; together they take a few minutes.

## The checks

**Node** (job `node`). Node 22: `npm test` fails on an older Node (`pretest` runs `scripts/node_floor.mjs`).

```bash
(cd stack && npm ci && npm test)
(cd stack/isolation_sandbox/client && node --test)
```

**Red team, as an A/B against the base** (jobs `redteam`, `admission-rules`; the verdict is `redteam-gate.yml`).
A change fails on what it breaks, not on a breach its base already had. See `redteam/README.md` ("A/B",
"Writing a probe that survives an A/B") for the classes and the rules a probe must follow.

```bash
node --test redteam/ab_compare.test.mjs redteam/live_gate.test.mjs redteam/pin_merge.test.mjs
bash redteam/ab.sh origin/main HEAD                      # report: redteam/artifacts/ab/report.md
bash redteam/ab.sh --suite admission origin/main HEAD    # the admission corpus, same comparison
REDTEAM_ONLY=<probe id> node redteam/run.mjs             # one probe, after npm ci in stack/
```

A change meant to stop an attack comes with a probe that breaches on its base and is contained on the head.
An open gap is either fixed or listed, with its reason, in `redteam/known_gaps.json`.

**Rust** (job `rust`), in `stack/isolation_sandbox`, with the toolchain the job pins (`RUSTUP_TOOLCHAIN`):

```bash
cargo test --workspace --locked
test -f target/debug/libaxis_channel.so                  # build.rs put the library beside axis-channel
cargo clippy --workspace --all-targets --locked -- -D warnings
```

CI does not run `cargo fmt`; don't reformat code your change does not touch.

**Python** (job `python`). Each suite imports a sibling module, so run it from its own directory:

```bash
(cd stack/scripts && python -m pytest -q test_check_stream_json_gating.py && bash wrap_required.test.sh)
(cd tests/router_test && python -m pytest -q test_router_ab_probe.py)
```

**Lint** (job `lint`), with the versions the job pins (ruff and shellcheck). Only the blocking tier fails:

```bash
ruff check --select E9,F63,F7,F82 .
git ls-files -- '*.sh' '*.bash' | xargs shellcheck --severity error
```

The job also checks scripts without an extension that start with a shell shebang.

**Windows release pin** (job `windows-release-pin`): a change to what the native Windows release is built from
must update `stack/platforms/windows/artifacts.json` in the same pull request.

```bash
bash .github/scripts/windows-release-pin.sh origin/main
```

## Not blocking, or not here

- The `rust-stable` job builds `axis-channel` with rustup's current stable, as `setup.sh` does in a clone, and
  checks that `axis-channel` and `libaxis_channel.so` are in `target/release`. It is not part of `ci-gate`: a new
  stable can turn it red with no change on our side. In `stack/isolation_sandbox`:
  `RUSTUP_TOOLCHAIN=stable cargo build --release --locked -p axis-channel && test -f target/release/axis-channel && test -f target/release/libaxis_channel.so`.
- The `microvm` job (the session microVM's e2e, then the red team with its live probes) runs on the GitHub
  runner's KVM and is not part of `ci-gate`. On a host with `/dev/kvm`, AXIS and the guest artifacts:
  `AXIS_BIN=<axis> ARTIFACTS=<dir> bash redteam/run_halo.sh`. Live probes report `skipped` without them.
  `bash stack/platforms/halo/build_release.sh --microvm` builds them as the job does: AXIS in
  `$BUILD_DIR/axis-linux-x86_64`, the rest in `$BUILD_DIR/microvm` (`BUILD_DIR` defaults to
  `~/.cache/gas-release`).
- `tests/agent_harness_integrations/` and `tests/lemonade_test/` need real hardware or inference access, and
  `tests/developer_journeys/` an installed desk; CI does not run them, though the lint job checks their scripts.
- Workflows under `.github/` are "ask first" (AGENTS.md).

## When a check fails only on your machine

- **TLS-inspecting proxy:** `npm ci` needs the corporate root CA in `NODE_EXTRA_CA_CERTS`. If `node-gyp` picks
  a Python without `gyp` (conda), set `npm_config_python=/usr/bin/python3`.
- **Your git config:** tests that commit read your global git config. With commit signing on and no signing
  agent they fail (`Couldn't get agent socket?`) on an unchanged `main` too. Rerun with
  `GIT_CONFIG_GLOBAL=/dev/null` before debugging the code.
- **Check the base first:** run the failing test on `origin/main` in a separate worktree. If it fails there too,
  it is not your change; say so in the pull request rather than working around it.

Never loosen an assertion, delete a test or skip it to make a check pass, and report what skipped and why
(AGENTS.md, "Tests").
