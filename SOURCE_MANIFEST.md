<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Source repository manifest

What this repository contains, where each third-party part comes from, and what a release needs.
Package-level detail (every npm package, Rust crate and Go module, with its version and license) is
in [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md); this file points to it rather than repeating
it. Update this file in the same pull request as a change that adds a top-level folder, a binary, a
media asset, a vendored file or a dependency.

## 1. Application

| | |
|-|-|
| Name | GAS (AMD Deskside Agent Gateway) |
| Repository | [github.com/silogen/GAS](https://github.com/silogen/GAS) |
| Version | Releases are git tags (`v0.1.0` is the first). This file describes the commit it is in. |
| License | MIT ([`LICENSE`](./LICENSE)), Copyright © Advanced Micro Devices, Inc., or its affiliates |
| Release contents | The Linux archive holds the tagged commit (`git archive`) and the built files under `prebuilt/` and `stack/isolation_sandbox/target/release/` (section 4); the Linux release also publishes an SPDX SBOM of it (`gas-<version>-linux-x86_64.spdx.json`, made by Syft in `.github/workflows/release.yml` and `stack/platforms/halo/sbom.sh`), which lists the guest kernel and every package in `rootfs.ext4`. The Windows release has no source files of its own: `gas-windows-host-<tag>.tar.gz` holds the host executables and `gas-guest-<tag>.tar.gz` the guest image (`stack/platforms/windows/pack_release.sh`; section 4). Both releases publish `linux-<GUEST_KERNEL_TAG>.tar.gz`, the guest kernel's source, and list it in their `SHA256SUMS`. |

## 2. Files

Every tracked file is first-party, MIT, with the AMD copyright and `SPDX-License-Identifier: MIT`
header, except those listed in section 3 (third-party) and section 7 (files that cannot carry a header).
"In the Linux archive" refers to the Linux release only; the Windows archives carry none of these files.

| Path | What it is | In the Linux archive | Needed at run time |
|------|------------|--------------|--------------------|
| `install.sh` | Installer from a clone | Yes | Yes |
| `stack/` | The product: gateway, broker, approver, sandbox and its Rust crates, catalogs, platform installers (`platforms/halo`, `platforms/windows`), Splunk app, scripts and demos | Yes | Yes, except `stack/demos/`, the `*.test.*` files and the e2e and demo scripts in `stack/scripts/` |
| `README.md`, `SECURITY.md`, `THREAT_MODEL.md`, `ARCHITECTURE_SEATS.md`, `CAPABILITY_DEMO.md`, `FOR_CLAUDE_CODE_USERS.md`, `THIRD_PARTY_NOTICES.md`, `SOURCE_MANIFEST.md`, `LICENSE` | Documentation and notices | Yes | No (documentation) |
| `tests/` | Integration, admission and developer-journey tests | Yes | No, except `tests/router_test/config.yaml`, the optional router's default configuration |
| `redteam/` | Red-team probes and scoring | Yes | No |
| `experiments/` | Measurements and prototypes | Yes | No, except `experiments/windows_native/ovmm/`, the source of the Windows release's Go binaries (section 4) |
| `.github/` | CI and release workflows | Yes | No (build and CI) |
| `.agents/skills/`, `.claude/skills` (a link to it), `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `TESTING_TODO.md` | Contributor and coding-agent instructions | Yes | No (development) |
| `.gitattributes`, `.gitignore`, `experiments/defenseclaw_judge/.gitignore` | Git configuration | Yes | No |

**Internal-only content** (not required to run a release): `tests/` (except the file named above),
`redteam/`, `experiments/` (except the folder named above), `stack/demos/`, `.github/`, `.agents/`,
`.claude/`, the contributor files above, and the build files `stack/Makefile`,
`stack/isolation_sandbox/Cargo.toml`, `Cargo.lock`, `stack/isolation_sandbox/guest/Containerfile` and
the `build-*.sh` and `pack_release.sh` scripts. They are in the Linux archive because it is the
tagged commit, unmodified.

## 3. Third-party content in the repository

| Content | Path | Original location | Version | License |
|---------|------|-------------------|---------|---------|
| DefenseClaw benchmark fixtures, schemas and security-suite corpora, unmodified | `tests/admission/defenseclaw/` | [cisco-ai-defense/defenseclaw](https://github.com/cisco-ai-defense/defenseclaw) | `be69263d` and `7dca866a` ([`provenance.yaml`](./tests/admission/defenseclaw/provenance.yaml)); each file pinned in `SHA256SUMS` and checked in CI | Apache-2.0, with its `LICENSE` and `NOTICE` beside it |
| One record in `fixtures/firewall-trust-expansion-chain-v1.jsonl` | `tests/admission/defenseclaw/fixtures/` | [neur26anonsub/ctrldataset2026](https://huggingface.co/datasets/neur26anonsub/ctrldataset2026) | `6c72cf19` | CC-BY-4.0 |
| Two records in `fixtures/actionfacts-chain-identity-v1.jsonl` | `tests/admission/defenseclaw/fixtures/` | [eval-aware/linuxarena-trajectories](https://huggingface.co/datasets/eval-aware/linuxarena-trajectories) | `45641faf` | MIT |
| SWE-bench task `pallets__flask-5014` (test-only) | `tests/agent_harness_integrations/claude_code/task/instance.json` | [princeton-nlp/SWE-bench](https://huggingface.co/datasets/princeton-nlp/SWE-bench), test split; its `test_patch` and `gold_patch` are from [pallets/flask](https://github.com/pallets/flask) | Dataset revision `e48e2bd1`; Flask base commit `7ee9ceb71e868944a46e1ff00b506772a53a4f1d` | SWE-bench: MIT. Flask's patches: BSD-3-Clause, with its `LICENSE.flask.rst` beside it. Field by field in [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md#1-in-this-repository) |
| Six τ-bench task instructions, each cut to its first 100 characters | `experiments/tokenomics_tau_bench/data/tasks_summary.txt` | [sierra-research/tau-bench](https://github.com/sierra-research/tau-bench) retail and airline test tasks | v0.1 (`experiments/tokenomics_tau_bench/RESULTS.md`) | MIT |

No other third-party source is copied into the repository.

## 4. Binaries

**In the repository:** none. The only non-text files are the two images in section 6.

**In the release archives**, built in CI. Source, version and license of each are in
[`THIRD_PARTY_NOTICES.md`, section 2](./THIRD_PARTY_NOTICES.md#2-in-the-release-archives).

| Binary | Archive | Built from |
|--------|---------|------------|
| `prebuilt/axis/{axis,axisd,axis-seccomp-launcher,axis-netns-helper}` | Linux | [ROCm/axis](https://github.com/ROCm/axis) @ `AXIS_REF` (`stack/platforms/halo/versions.env`); Apache-2.0, with its `LICENSE` and `THIRD_PARTY_NOTICES.md` beside them in `prebuilt/axis/` |
| `prebuilt/microvm/firecracker` | Linux | [firecracker-microvm/firecracker](https://github.com/firecracker-microvm/firecracker) @ `FC_VERSION`; Apache-2.0 |
| `prebuilt/microvm/vmlinux`; `vmlinux-6.18` | Linux; Windows | [amazonlinux/linux](https://github.com/amazonlinux/linux) @ `GUEST_KERNEL_TAG`, unmodified source, configured by `stack/isolation_sandbox/guest/kernel-config.fragment`; GPL-2.0-only |
| `prebuilt/microvm/rootfs.ext4`; `rootfs.ext4` | Linux; Windows | Ubuntu 24.04 packages, AXIS (with its `LICENSE` and `THIRD_PARTY_NOTICES.md` in `/usr/share/doc/axis/`), and this repository's `guest/` files and Rust binaries (`stack/isolation_sandbox/guest/Containerfile`); each package's own license |
| `workspace.ext4` | Windows | An empty ext4 file system made by `stack/platforms/windows/pack_release.sh`; no third-party content |
| `stack/isolation_sandbox/target/release/{sandbox-helper,axis-channel,libaxis_channel.so}` | Linux | This repository (`stack/isolation_sandbox/`); MIT, with the crates in `Cargo.lock` |
| `/usr/local/bin/{sandbox-runner,axis-channel}` inside `rootfs.ext4` | Linux; Windows | This repository (`stack/isolation_sandbox/`), built by `stack/isolation_sandbox/guest/Containerfile`; MIT, with the crates in `Cargo.lock` |
| `openvmm.exe` | Windows | [microsoft/openvmm](https://github.com/microsoft/openvmm) @ `6feb6f0e`, pinned by sha256 in `.github/workflows/windows-release.yml`; MIT |
| `ovmm-helper.exe`, `console-interrupt.exe` | Windows | This repository (`experiments/windows_native/ovmm/`); MIT, with the modules in `go.sum` |

**Legal files beside them**, written by the pack scripts from the inputs above (the Linux archive's
`prebuilt/`; the Windows guest archive's `guest/`, which has no Firecracker files). Each is listed in
[`THIRD_PARTY_NOTICES.md`, section 2](./THIRD_PARTY_NOTICES.md#2-in-the-release-archives).

| Files | Archive | Written from |
|-------|---------|--------------|
| `axis/LICENSE`, `axis/THIRD_PARTY_NOTICES.md` | Linux; Windows | AXIS's release archive (`axis-linux-x86_64.tar.gz`); the pack fails without either |
| `microvm/firecracker.{LICENSE,NOTICE,THIRD-PARTY}` | Linux | The Firecracker release tarball, each file checked against its `SHA256SUMS` |
| `microvm/vmlinux.config`; `vmlinux.config` | Linux; Windows | The kernel build (`build-kernel.sh`) |
| `microvm/rootfs-packages/`; `rootfs-packages/` | Linux; Windows | `rootfs.ext4`, read with `debugfs` (`rootfs_packages` in `stack/platforms/halo/prebuilt.sh`): `packages.tsv`, every package's copyright file, `var/lib/dpkg/status`, `etc/os-release` |
| `microvm/SOURCES`; `SOURCES` | Linux; Windows | `guest_sources` in `stack/platforms/halo/prebuilt.sh`: the kernel source asset and its sha256, each Ubuntu source package and version with its Launchpad location |
| `crates/`; `crates/` | Linux; Windows | `stack/platforms/halo/crate_licenses.sh`: the license files from the crates.io archive of each crate in `Cargo.lock` the Rust binaries link, checked against its checksum |

## 5. Dependencies

| Kind | Declared in | Resolved in (name, version, location) | Licenses |
|------|-------------|---------------------------------------|----------|
| npm packages, including those `npm ci` pulls at install time | `stack/package.json` | `stack/package-lock.json` (registry.npmjs.org) | [Notices, section 3](./THIRD_PARTY_NOTICES.md#3-installed-on-the-users-machine) |
| Prebuilt native libraries pulled by `better-sqlite3` and `onnxruntime-node` at install time | their npm packages' install scripts | `better-sqlite3`: its GitHub release for the locked version (`prebuild-install`). `onnxruntime-node`: NuGet, when it needs a build its package does not include | MIT |
| Rust crates | `stack/isolation_sandbox/Cargo.toml` and `crates/*/Cargo.toml` | `stack/isolation_sandbox/Cargo.lock` (crates.io) | [Notices, section 2](./THIRD_PARTY_NOTICES.md#2-in-the-release-archives) |
| Go modules | `experiments/windows_native/ovmm/go.mod` | `experiments/windows_native/ovmm/go.sum` (proxy.golang.org) | [Notices, section 2](./THIRD_PARTY_NOTICES.md#2-in-the-release-archives) |
| Components the installers download (Node.js and nvm, DefenseClaw, Claude Code, Go, AXIS, Firecracker, the guest kernel, Lemonade, the optional vLLM Semantic Router, `huggingface_hub` and router models) | `stack/platforms/halo/versions.env`, `stack/platforms/windows/versions.json` and the scripts named in the notices | the same files: each component's version or commit, download location and, where pinned, sha256 | [Notices, section 3](./THIRD_PARTY_NOTICES.md#3-installed-on-the-users-machine) |
| Development and CI tools (not shipped) | `.github/workflows/` | the same files | [Notices, section 4](./THIRD_PARTY_NOTICES.md#4-development-and-ci-only) |
| Red-team source data downloaded during development (InjecAgent, AgentDojo; not shipped or committed) | `SOURCES` in `stack/scripts/harness_openings_redteam.mjs` | the same file: each source's commit, raw GitHub location and per-file sha256 | [Notices, section 4](./THIRD_PARTY_NOTICES.md#4-development-and-ci-only) |

## 6. Media assets

| File | Origin | License |
|------|--------|---------|
| `stack/assets/architecture.svg` | Written by `stack/assets/make_architecture.py` (this repository); no third-party artwork, icons or logos | MIT |
| `stack/assets/trust-boundaries.svg` | Hand-written SVG (this repository); no third-party artwork, icons or logos | MIT |
| `experiments/gpu_telemetry/results/20261008T180721Z/timeline.png` | The chart `experiments/gpu_telemetry/analyze.mjs` draws as `timeline.svg` (900 × 698) from AMD's own measurement run, saved as PNG; no third-party artwork, icons or logos | MIT |

No other image, font, audio or video file is in the repository.

## 7. Files that cannot carry a header

These are first-party (MIT, under the root `LICENSE`) unless section 3 says otherwise. They have no
header because the format has no comments or because their bytes are compared exactly.

| Files | Why |
|-------|-----|
| `*.json`, `*.jsonl` | JSON has no comment syntax |
| `stack/catalog/*.digest` | One-line `sha256:` pins, read as the whole file |
| `stack/isolation_sandbox/Cargo.lock`, `experiments/windows_native/ovmm/go.sum` | Generated by Cargo and Go |
| `experiments/windows_native/ovmm/go.mod` | Maintained by the Go tool; a change to it requires a new pinned Windows release (`.github/scripts/windows-release-pin.sh`) |
| `experiments/windows_native/ovmm/guest/testdata/term_filter_golden.txt` | Expected test output, compared byte for byte |
| `tests/admission/defenseclaw/` (section 3) | Third-party, kept unmodified and pinned by `SHA256SUMS` |
| `.claude/skills` | A symbolic link to `.agents/skills` |
| `LICENSE` | The license itself |
