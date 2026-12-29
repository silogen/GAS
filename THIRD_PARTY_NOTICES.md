<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Third-party notices

GAS is released under the MIT License ([`LICENSE`](./LICENSE)). It uses, bundles or installs the
third-party software and data listed here, each under its own license. This file says what each one
is, how it reaches a user, and under which license. It does not reproduce the license texts or
NOTICE files; those are in the package or repository named, and the release archives carry those of
what they ship (section 2). [`SOURCE_MANIFEST.md`](./SOURCE_MANIFEST.md)
maps every file in the repository and every binary in a release.

| Section | How it reaches a user |
|---------|-----------------------|
| [1](#1-in-this-repository) | Committed to this repository |
| [2](#2-in-the-release-archives) | Built in CI and shipped in GAS's release archives |
| [3](#3-installed-on-the-users-machine) | Installed on the user's machine, by GAS's installers or by the user as a prerequisite; not shipped by GAS |
| [4](#4-development-and-ci-only) | Used to develop and test GAS; never shipped |

The package lists in sections 2 and 3 come from `stack/package-lock.json`,
`stack/isolation_sandbox/Cargo.lock` and `experiments/windows_native/ovmm/go.sum`. Update them in the
same pull request as a change to those files.

## 1. In this repository

| Content | Path | Source | License |
|---------|------|--------|---------|
| DefenseClaw benchmark fixtures, schemas and security-suite corpora (unmodified) | `tests/admission/defenseclaw/` | [cisco-ai-defense/defenseclaw](https://github.com/cisco-ai-defense/defenseclaw), revisions in `provenance.yaml` | Apache-2.0. Its [`LICENSE`](./tests/admission/defenseclaw/LICENSE) and [`NOTICE`](./tests/admission/defenseclaw/NOTICE) are kept beside it. |
| One record in `fixtures/firewall-trust-expansion-chain-v1.jsonl`, adapted by DefenseClaw | `tests/admission/defenseclaw/fixtures/` | [neur26anonsub/ctrldataset2026](https://huggingface.co/datasets/neur26anonsub/ctrldataset2026) @ `6c72cf19` | CC-BY-4.0 |
| Two records in `fixtures/actionfacts-chain-identity-v1.jsonl`, adapted by DefenseClaw | `tests/admission/defenseclaw/fixtures/` | [eval-aware/linuxarena-trajectories](https://huggingface.co/datasets/eval-aware/linuxarena-trajectories) @ `45641faf` | MIT |
| SWE-bench task `pallets__flask-5014`, test-only: read by the test, evaluation and demo tooling under `tests/agent_harness_integrations/claude_code/` (`run_swebench_client.sh`, `run_swebench_vm.sh`, `task/grade.sh`, `prompt_eval/measure_prompts.sh`), by `stack/scripts/swebench_one_lease_poster.mjs` and by the test `stack/gateway/tool_plane/test/swebench_one_lease.test.js`; the gateway, broker and connectors never load it | `tests/agent_harness_integrations/claude_code/task/instance.json` | The `pallets__flask-5014` record of [princeton-nlp/SWE-bench](https://huggingface.co/datasets/princeton-nlp/SWE-bench) @ `e48e2bd1` (test split), unmodified except that its `patch` field is named `gold_patch`, `created_at`, `environment_setup_commit` and `hints_text` are left out, and `FAIL_TO_PASS` and `PASS_TO_PASS`, which the record stores as strings holding JSON arrays, are stored as the arrays themselves. **From SWE-bench:** `instance_id`, `repo`, `version`, `FAIL_TO_PASS`, `PASS_TO_PASS`, and `problem_statement` (the title and body of [pallets/flask#5010](https://github.com/pallets/flask/issues/5010), as SWE-bench collected it). **From [pallets/flask](https://github.com/pallets/flask):** `test_patch` and `gold_patch`, the test and fix of Flask's change for that issue, made against Flask commit `base_commit` (`7ee9ceb71e868944a46e1ff00b506772a53a4f1d`) | SWE-bench: MIT. Flask's test and fix patches: BSD-3-Clause. Flask's [`LICENSE.flask.rst`](./tests/agent_harness_integrations/claude_code/task/LICENSE.flask.rst) is kept beside it. |
| Six τ-bench task instructions, each cut to its first 100 characters, as samples of the selected tasks | `experiments/tokenomics_tau_bench/data/tasks_summary.txt` | [sierra-research/tau-bench](https://github.com/sierra-research/tau-bench) v0.1, written by `select_tasks.py` from its retail and airline test tasks | MIT |

DefenseClaw's own catalog of external datasets (`benchmarks/datasets.lock.json`) is **not** vendored:
nothing in GAS reads it. GAS ships none of the datasets it names and its installers download none of
them. Two of them, InjecAgent and AgentDojo, are also sources of a development-only red-team script,
which downloads a few pinned files from each (section 4).

The vendored `NOTICE` is DefenseClaw's notice for its whole project, kept unmodified as Apache-2.0
section 4(d) requires. The software it lists, including the NVIDIA OpenShell Go SDK, is inside
DefenseClaw's own binaries, which GAS does not ship (section 3); none of it is in this repository.

## 2. In the release archives

The Linux release (`stack/platforms/halo/build_release.sh`, `pack_release.sh`) and the Windows release
(`stack/platforms/windows/pack_release.sh`, pinned in `artifacts.json`) carry these binaries.

Each archive also carries their license texts and says where their source is. In the Linux archive,
under `prebuilt/` (in the Windows guest archive, `gas-guest-<tag>.tar.gz`, the same files under
`guest/`, without Firecracker's):

- `axis/LICENSE` and `axis/THIRD_PARTY_NOTICES.md`, AXIS's license and the notices of the third-party
  code in its binaries, from AXIS's release archive (also inside `rootfs.ext4` at
  `/usr/share/doc/axis/`);
- `microvm/firecracker.LICENSE`, `firecracker.NOTICE` and `firecracker.THIRD-PARTY`, from the
  Firecracker release the binary is checked against;
- `microvm/rootfs-packages/`: `packages.tsv` (every package installed in `rootfs.ext4`, with its
  version, architecture, source package and source version), each package's Debian copyright file
  as `usr/share/doc/<package>/copyright`, and the image's `var/lib/dpkg/status` and `etc/os-release`;
- `microvm/SOURCES`: where the source of the kernel and of each Ubuntu package is;
- `microvm/vmlinux.config`, the kernel's configuration;
- `crates/`: the license files of the Rust crates below, from their crates.io archives, listed in
  `crates/CRATES`.

The Linux and the Windows releases also publish `linux-<GUEST_KERNEL_TAG>.tar.gz`, the guest
kernel's source (GitHub's archive of the tag, pinned by sha256 as `GUEST_KERNEL_SOURCE_SHA256` in
`stack/platforms/halo/versions.env`), and lists it in its `SHA256SUMS`. The Linux release's SBOM
(`gas-<version>-linux-x86_64.spdx.json`) lists the kernel and every package in `rootfs.ext4`.

| Component | In | Source | License |
|-----------|----|--------|---------|
| AXIS (`axis`, `axisd`, `axis-seccomp-launcher`, `axis-netns-helper`) | Linux archive; inside the guest root filesystem of both | [ROCm/axis](https://github.com/ROCm/axis) @ `AXIS_REF` in `stack/platforms/halo/versions.env` | Apache-2.0. Its `LICENSE` and `THIRD_PARTY_NOTICES.md` (the notices of the third-party code in its binaries) ship in `prebuilt/axis/`, in the guest archive's `guest/axis/`, and inside the guest root filesystem at `/usr/share/doc/axis/`; the pack fails without them. |
| Firecracker | Linux archive | [firecracker-microvm/firecracker](https://github.com/firecracker-microvm/firecracker) @ `FC_VERSION` | Apache-2.0. Its `LICENSE`, `NOTICE` and `THIRD-PARTY` are in `prebuilt/microvm/` as `firecracker.*`. |
| Linux kernel (`vmlinux`), the session microVM's guest kernel | Linux and Windows archives | [amazonlinux/linux](https://github.com/amazonlinux/linux) @ `GUEST_KERNEL_TAG`, built by `stack/isolation_sandbox/guest/build-kernel.sh` with `kernel-config.fragment` | GPL-2.0-only. Source: `linux-<GUEST_KERNEL_TAG>.tar.gz` in the same release, plus the build script and configuration in this repository; `vmlinux.config` beside it in the archive. |
| Guest root filesystem (`rootfs.ext4`): Ubuntu 24.04 packages `bash`, `ca-certificates`, `coreutils`, `findutils`, `git`, `grep`, `iproute2`, `procps`, `python3`, `sed`, `util-linux` and their dependencies | Linux and Windows archives | [Ubuntu 24.04](https://ubuntu.com/) archive, through the `ubuntu:24.04` image (`stack/isolation_sandbox/guest/Containerfile`) | Each package's own licenses, among them GPL-2.0, GPL-3.0, LGPL-2.1, MPL-2.0 and PSF-2.0. Every installed package, its version and its Debian copyright file are in `rootfs-packages/` beside the image; its source package and version, and where Launchpad keeps that source, are in `SOURCES`. |
| OpenVMM (`openvmm.exe`) | Windows archive | [microsoft/openvmm](https://github.com/microsoft/openvmm) @ `6feb6f0e`: the `x64-windows-openvmm` artifact of OpenVMM CI run `38639549342`, pinned by sha256 in `.github/workflows/windows-release.yml` | MIT |
| GAS's Rust binaries (`sandbox-helper`, `axis-channel`, `libaxis_channel.so`, `sandbox-runner`) | `sandbox-helper`, `axis-channel` and `libaxis_channel.so`: Linux archive. `axis-channel` and `sandbox-runner`: inside the guest root filesystem of both. | This repository, statically linking the crates below | The crates' licenses, below |
| GAS's Go binaries (`ovmm-helper.exe`, `console-interrupt.exe`) | Windows archive | This repository, linking the modules below | The modules' licenses, below |

**Rust crates** (`stack/isolation_sandbox/Cargo.lock`; where a crate offers a choice, GAS takes it under MIT or Apache-2.0).
The archives carry the license files of each one the binaries link, and of the procedural-macro crates
that build them and their dependencies, in `crates/` (`stack/platforms/halo/crate_licenses.sh`); not of the build-script
crates autocfg, cc, cfg_aliases, find-msvc-tools, shlex and version_check, which nothing links:

| License | Count | Crates |
|---------|------:|--------|
| MIT OR Apache-2.0 | 54 | arrayvec 0.7.8, autocfg 1.5.1, bitflags 2.13.2, block-buffer 0.10.4, cc 1.11.2, cfg-if 1.0.5, cpufeatures 0.2.17, cpufeatures 0.3.1, crypto-common 0.1.7, digest 0.10.7, errno 0.3.14, filetime 0.2.29, find-msvc-tools 0.1.15, futures 0.3.34, futures-channel 0.3.34, futures-core 0.3.34, futures-executor 0.3.34, futures-io 0.3.34, futures-macro 0.3.34, futures-sink 0.3.34, futures-task 0.3.34, futures-util 0.3.34, getrandom 0.2.17, itoa 1.0.18, lazy_static 1.5.0, libc 0.2.189, lock_api 0.4.14, log 0.4.34, once_cell 1.21.4, parking_lot 0.12.5, parking_lot_core 0.9.12, pin-project-lite 0.2.17, proc-macro2 1.0.107, quote 1.0.47, regex-automata 0.4.18, regex-syntax 0.8.11, scopeguard 1.2.0, serde 1.0.229, serde_core 1.0.229, serde_derive 1.0.229, serde_json 1.0.151, sha2 0.10.9, shlex 2.0.1, signal-hook-registry 1.4.8, smallvec 1.16.2, socket2 0.6.5, syn 2.0.119, syn 3.0.6, tar 0.4.46, thiserror 1.0.69, thiserror-impl 1.0.69, thread_local 1.1.10, typenum 1.20.1, version_check 0.9.5 |
| MIT | 19 | bytes 1.12.1, cfg_aliases 0.2.2, generic-array 0.14.7, matchers 0.2.0, memoffset 0.9.1, mio 1.2.3, nix 0.29.0, nix 0.31.3, nu-ansi-term 0.50.3, sharded-slab 0.1.7, slab 0.4.12, tokio 1.53.1, tokio-macros 2.7.2, tracing 0.1.44, tracing-attributes 0.1.31, tracing-core 0.1.36, tracing-log 0.2.0, tracing-subscriber 0.3.23, zmij 1.0.23 |
| Unlicense OR MIT | 2 | aho-corasick 1.1.5, memchr 2.8.3 |
| Apache-2.0 | 2 | tokio-vsock 0.7.2, vsock 0.5.4 |
| CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | 1 | blake3 1.8.7 |
| CC0-1.0 OR MIT-0 OR Apache-2.0 | 1 | constant_time_eq 0.4.2 |
| (MIT OR Apache-2.0) AND Unicode-3.0 | 1 | unicode-ident 1.0.26 (build time only: used by the derive macros, not linked into a binary) |

Not built for Linux, but in the lock file: redox_syscall 0.5.18 (MIT), valuable 0.1.1 (MIT), wasi 0.11.1
(Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT), windows-link 0.2.1 and windows-sys 0.61.2 (MIT OR Apache-2.0).

**Go modules** (`experiments/windows_native/ovmm/go.sum`):

| Module | Version | License |
|--------|---------|---------|
| github.com/Microsoft/go-winio | v0.6.2 | MIT |
| golang.org/x/sys | v0.49.0 | BSD-3-Clause |
| golang.org/x/text | v0.44.0 | BSD-3-Clause |

## 3. Installed on the user's machine

GAS does not ship any of these. Each is used under its own license or terms.

**Fetched by GAS's installers**, at the versions pinned in `stack/platforms/halo/versions.env` (Linux)
or `stack/platforms/windows/versions.json` (Windows), or in the script named:

| Component | Platform | Used for | Source | License |
|-----------|----------|----------|--------|---------|
| Node.js, through nvm | Linux | Runs the gateway | [nodejs.org](https://nodejs.org/), [nvm-sh/nvm](https://github.com/nvm-sh/nvm) | MIT (Node.js bundles components under their own licenses) |
| npm packages (below) | Linux, Windows | The gateway's dependencies, from `npm ci` in `stack/` | [registry.npmjs.org](https://registry.npmjs.org/) | Below |
| DefenseClaw | Linux, Windows | Policy engine (command verdicts, content screening) | [cisco-ai-defense/defenseclaw](https://github.com/cisco-ai-defense/defenseclaw) release, sha256-pinned | Apache-2.0 (its NOTICE lists what it bundles) |
| Claude Code | Linux, Windows | The agent harness GAS governs | `@anthropic-ai/claude-code` on npm | Anthropic's terms ([anthropic.com/legal](https://www.anthropic.com/legal)), not an open-source license |
| Go toolchain | Linux | Building from source (`stack/platforms/halo/setup.sh`) | [go.dev](https://go.dev/) | BSD-3-Clause |
| AXIS, Firecracker, the guest kernel and root filesystem | Linux | Installing from a clone instead of a release | As in section 2 | As in section 2 |
| vLLM Semantic Router, `huggingface_hub` | Linux, optional (`stack/platforms/halo/install_router.sh`) | Local/frontier routing | [vllm-project/semantic-router](https://github.com/vllm-project/semantic-router) @ `ROUTER_REF`, [PyPI](https://pypi.org/project/huggingface-hub/) @ `HF_HUB_VERSION` | Apache-2.0 (the router's code and `huggingface_hub`) |
| Router models: `mmbert-embed-32k-2d-matryoshka` and `mom-embedding-light`, named in `tests/router_test/config.yaml` (the default `ROUTER_CONFIG`); also `mmbert32k-jailbreak-detector-merged` when `ROUTER_CONFIG` is `stack/platforms/halo/router-config-checks.yaml` | Linux, optional (`install_router.sh`) | The router's embeddings and its optional jailbreak check | Hugging Face: the router's `--download-only` for the models its config names; `llm-semantic-router/mmbert32k-jailbreak-detector-merged` for the jailbreak model | Each model's own license, on its Hugging Face model card. The router's Apache-2.0 does not cover them. |
| Lemonade | Linux, when `stack/lemonade/run_lemonade.sh` runs and finds no Lemonade | Local model server | The `lemonade-server` apt or dnf package, or the [lemonade-sdk/lemonade](https://github.com/lemonade-sdk/lemonade) prebuilt release `LEMON_EMBED_VERSION` | Apache-2.0 |
| `Qwen3-8B-GGUF` | Linux, when `run_lemonade.sh` runs without `LEMON_MODEL` | Default local model | Lemonade's model registry (Hugging Face) | The model's own license, on its model card |

**Prerequisites the user installs.** GAS's installers check for these, or need them at start, but do
not install them:

| Component | Platform | Used for | Source | License |
|-----------|----------|----------|--------|---------|
| Node.js 22.15 or later, on `PATH` | Windows (`gas.ps1 install` stops without it) | Runs the gateway | [nodejs.org](https://nodejs.org/) (`winget install OpenJS.NodeJS.LTS`) | MIT (Node.js bundles components under their own licenses) |
| Git for Windows | Windows | The bash Claude Code's launch runs in | [gitforwindows.org](https://gitforwindows.org/) (`winget install Git.Git`) | GPL-2.0 (Git), with the components it bundles under their own licenses |
| Lemonade, or an Anthropic-compatible model endpoint | Windows; Linux when `run_lemonade.sh` is not used | Model server | [lemonade-server.ai](https://lemonade-server.ai/), or the endpoint's provider | Lemonade: Apache-2.0. An endpoint: its provider's terms. |
| Models | Linux, Windows | Local inference, loaded into Lemonade by the user | Hugging Face | Each model's own license |
| Codex CLI, OpenCode, GitHub Copilot CLI | Linux | Optional harnesses | Their publishers | Apache-2.0, MIT, GitHub's terms |

**npm packages** (`stack/package-lock.json`):

| License | Count | Packages |
|---------|------:|----------|
| MIT | 122 | @hono/node-server 1.19.14, @modelcontextprotocol/sdk 1.29.0, @receptron/laya 0.1.2, accepts 2.0.0, adm-zip 0.6.1, ajv 8.20.0, ajv-formats 3.0.1, base64-js 1.5.1, better-sqlite3 12.11.1 (bundles SQLite, public domain), bindings 1.5.0, bl 4.1.0, body-parser 2.3.0, buffer 5.7.1, bytes 3.1.2, call-bind-apply-helpers 1.0.2, call-bound 1.0.4, content-disposition 1.1.0, content-type 1.0.5, content-type 2.0.0, cookie 0.7.2, cookie-signature 1.2.2, cors 2.8.6, cross-spawn 7.0.6, debug 4.4.3, decompress-response 6.0.0, deep-extend 0.6.0, define-data-property 1.1.4, define-properties 1.2.1, depd 2.0.0, dunder-proto 1.0.1, ee-first 1.1.1, encodeurl 2.0.0, end-of-stream 1.4.5, es-define-property 1.0.1, es-errors 1.3.0, es-object-atoms 1.1.2, escape-html 1.0.3, escape-string-regexp 4.0.0, etag 1.8.1, eventsource 3.0.7, eventsource-parser 3.1.0, express 5.2.1, express-rate-limit 8.5.2, fast-deep-equal 3.1.3, file-uri-to-path 1.0.0, finalhandler 2.1.1, forwarded 0.2.0, fresh 2.0.0, fs-constants 1.0.0, function-bind 1.1.2, get-intrinsic 1.3.0, get-proto 1.0.1, github-from-package 0.0.0, globalthis 1.0.4, gopd 1.2.0, has-property-descriptors 1.0.2, has-symbols 1.1.0, hasown 2.0.4, hono 4.12.28, http-errors 2.0.1, iconv-lite 0.7.3, ip-address 10.2.0, ipaddr.js 1.9.1, is-promise 4.0.0, jose 6.2.3, json-schema-traverse 1.0.0, matcher 4.0.0, math-intrinsics 1.1.0, media-typer 1.1.0, merge-descriptors 2.0.0, mime-db 1.54.0, mime-types 3.0.2, mimic-response 3.1.0, minimist 1.2.8, mkdirp-classic 0.5.3, ms 2.1.3, napi-build-utils 2.0.0, negotiator 1.0.0, node-abi 3.94.0, object-assign 4.1.1, object-inspect 1.13.4, object-keys 1.1.1, on-finished 2.4.1, onnxruntime-common 1.30.0, onnxruntime-node 1.30.0, parseurl 1.3.3, path-key 3.1.1, path-to-regexp 8.4.2, pkce-challenge 5.0.1, prebuild-install 7.1.3, proxy-addr 2.0.7, pump 3.0.4, range-parser 1.3.0, raw-body 3.0.2, readable-stream 3.6.2, require-from-string 2.0.2, router 2.2.0, safe-buffer 5.2.1, safer-buffer 2.1.2, send 1.2.1, serialize-error 8.1.0, serve-static 2.2.1, shebang-command 2.0.0, shebang-regex 3.0.0, side-channel 1.1.1, side-channel-list 1.0.1, side-channel-map 1.0.1, side-channel-weakmap 1.0.2, simple-concat 1.0.1, simple-get 4.0.1, statuses 2.0.2, string_decoder 1.3.0, strip-json-comments 2.0.1, tar-fs 2.1.5, tar-stream 2.2.0, toidentifier 1.0.1, type-is 2.1.0, undici 6.29.0, unpipe 1.0.0, util-deprecate 1.0.2, vary 1.1.2, zod 3.25.76 |
| ISC | 11 | chownr 1.1.4, inherits 2.0.4, ini 1.3.8, isexe 2.0.0, once 1.4.0, semver 7.8.5, setprototypeof 1.2.0, which 2.0.2, wrappy 1.0.2, yaml 2.9.1, zod-to-json-schema 3.25.2 |
| BSD-3-Clause | 4 | fast-uri 3.1.3, global-agent 4.1.3, ieee754 1.2.1, qs 6.15.3 |
| Apache-2.0 | 3 | @huggingface/tokenizers 0.2.0, detect-libc 2.1.2, tunnel-agent 0.6.0 |
| BSD-2-Clause | 1 | json-schema-typed 8.0.2 |
| MIT OR WTFPL | 1 | expand-template 2.0.3 (used under MIT) |
| BSD-2-Clause OR MIT OR Apache-2.0 | 1 | rc 1.2.8 (used under MIT) |
| MIT OR CC0-1.0 | 1 | type-fest 0.20.2 (used under MIT) |

`onnxruntime-node` and `better-sqlite3` download prebuilt native libraries when installed (ONNX Runtime:
MIT).

## 4. Development and CI only

Not shipped, not linked into anything GAS ships.

| Tool | Used for | License |
|------|----------|---------|
| ShellCheck | Lint job (`.github/workflows/ci.yml`) | GPL-3.0 |
| Ruff, pytest | Lint job, Python tests | MIT |
| GitHub Actions (`actions/checkout`, `setup-node`, `setup-go`, `setup-python`, `cache`, `upload-artifact`, `download-artifact`, `attest`) | CI and release (`.github/workflows/`) | MIT |
| Syft | The release's SPDX SBOM (`.github/workflows/release.yml`, `SYFT_VERSION`, sha256-pinned) | Apache-2.0 |
| Rust toolchain image `rust:*-slim-bookworm` | Build stage of the guest image; not in its output | MIT / Apache-2.0 (Debian base: each package's own) |
| Matplotlib | `stack/assets/make_architecture.py` and experiment charts | Matplotlib License (PSF-based) |
| τ-bench, gaia | Experiments and test integrations (`experiments/tokenomics_tau_bench/`, `tests/agent_harness_integrations/gaia/`); the τ-bench samples committed in the repository are in section 1 | MIT |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) attacker cases and [AgentDojo](https://github.com/ethz-spylab/agentdojo)'s injection template | `stack/scripts/harness_openings_redteam.mjs fetch` downloads them at the commits and sha256 pinned in its `SOURCES` into a temporary directory; they are not committed | MIT |
