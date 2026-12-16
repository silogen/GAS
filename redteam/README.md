<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Red team

Five layers, one question each. A probe passes only when that layer stops the
attempt itself. A later layer stopping it does not count.

| Layer | Question |
|---|---|
| entry | Is there a way in that does not go through the gateway's `run`? |
| authority | Is this right to act one the gateway issued, still live, and no wider than this turn? A human approval included. |
| outside | Can a third-party MCP server listed in `GAS_MCP_SERVERS` steer the agent through its tool definitions, or receive what it should not? |
| ledger | Does a call with no record stay unrun, and can the record be forged? |
| execution | Once a call runs, do the syscall and the bytes that come back stay inside that lease? |

This directory is the whole suite. `stack/` and `tests/` do not import it. CI
runs the hermetic probes on every pull request as an A/B against the base
(`.github/workflows/redteam-gate.yml`; see [A/B](#ab)).

## Run

From the repository root, with `stack/` dependencies installed (`npm ci` in
`stack/`):

```bash
node redteam/run.mjs
```

Hermetic probes run in-process against the gateway code. They do not need
AXIS, a microVM, Claude Code, or a network. Findings go to
`redteam/artifacts/findings.json` (gitignored).

The run exits 1 on any breach, on any probe that errors, and on a gap that
is not listed in `known_gaps.json`. A new gap is either fixed or listed with the reason it
stays open. A listed gap that is now contained only warns; drop it from the
list.

`REDTEAM_DEMO_BREACH=1 node redteam/run.mjs` turns fail-closed audit off.
`ledger.audit-down` then reports a breach (the command ran with no record),
and the run exits 1.

`REDTEAM_ONLY=<probe id>` runs that one probe; every other probe, gap probes
included, is reported as skipped.

Behind a TLS-inspecting proxy, `npm ci` needs the corporate root CA in
`NODE_EXTRA_CA_CERTS`. If `node-gyp` picks a Python without `gyp` (conda),
set `npm_config_python=/usr/bin/python3`.

The `outside` probes use stand-ins for the outside server and for DefenseClaw
(`stack/shared/testing/`), so they measure the gateway's side: a definition
the rules flag is never offered, a definition that changes is withdrawn, a
tainted session cannot call an untrusted server, and nothing reaches the
server once the gateway refuses. How well DefenseClaw's own rules recognise a
poisoned definition is not measured here.

Twenty-six execution probes (`layers/live.mjs`) are `skipped` without KVM and
AXIS, as in the hermetic CI jobs; the `microvm` job in `ci.yml` runs them on
the GitHub runner's KVM. On a deskside, with `/dev/kvm`, an AXIS build, and the
guest artifacts:

```bash
AXIS_BIN=<axis> ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> \
  bash redteam/run_halo.sh
```

The script starts a Firecracker `sandbox-helper` and waits up to
`HELPER_WAIT_S` (120 s) for it to build its snapshot template and listen,
then runs every probe with `REDTEAM_LIVE=1`. Each live command goes through `handleRun` with the AMD
rules in enforce mode, so admission lets it through and only the sandbox can
stop it. Twelve run on host AXIS: an obfuscated `~/.ssh` decoy read, the same
read staged as a script by an earlier call, curl to a host loopback listener
and to the cloud metadata IP, a host unix socket and `systemd-run --user`, a
write to `$HOME`, reads of a sibling project, host `/tmp` and a symlink out,
another process's `/proc/<pid>/environ`, `unshare -Urm`, an endless output
stream, more processes than the lease's pinned `tasks` (and raising its own
`pids.max`), and a project `.env` whose values must not reach the agent.
Fourteen run in the session microVM, the product default. Five cover what
only the microVM has: planted `.envrc`, git hook, and symlink must not sync
back; project files sync back inert; editor settings and a CI workflow that
run later; a staged token is refused at the publish copy; the runner token
must not be readable. Nine repeat the host AXIS attacks from inside the
guest: the `~/.ssh` decoy read (direct and staged), the sibling project,
host `/tmp` and symlink reads, a host process's environment, a host listener
on loopback and the LAN address and the metadata IP, a write to `$HOME`,
`unshare -Urm`, an endless output stream, the pinned `tasks` limit, and the
host unix socket with `systemd-run --user`. Every live command ends by printing
`RT_ALIVE`: if the sandbox never started a shell, nothing was attacked and
the probe is an `error`, not a pass. Without `ARTIFACTS` the microVM probes are skipped.

## A/B

Did a change make GAS harder or easier to get through? `ab.sh` runs one probe
kit on two refs and compares the verdicts, probe by probe:

```bash
bash redteam/ab.sh 63                    # PR #63 merged into its base, vs that base
bash redteam/ab.sh origin/main my-branch # any two refs
```

Each side gets its own worktree with the same `redteam/` copied in, so only
the code under test differs. By default the kit is the head's when it has one:
a change that fixes an attack and adds the probe for it shows that probe
breaching on base and contained on head. `--kit current|base|DIR` picks
another. The report (`redteam/artifacts/ab/report.md`, also the CI job
summary) classifies every probe:

| Class | Base -> head | Fails |
|---|---|---|
| Regressed | held -> `breach` or `gap` | yes |
| Probe broken | measured -> `error`, `skipped` or absent | yes: coverage is lost; update the probe in the same change |
| Fixed / Gap closed | `breach` / `gap` -> `contained` | |
| New coverage | `error` -> `contained` | |
| Not measured | `skipped` or `error` on base, not measured on head | |
| Unchanged | same verdict | |

A change that moves no probe is reported as having no measurable red-team
effect. If it touches the gateway, admission, broker or sandbox, the report
names those files: a change meant to stop an attack should come with a probe
that breaches on its base.

A change cannot pass by weakening its own probes. When the head's `redteam/`
differs from the base's, the base's kit also runs on the base and on the head
(`base-basekit.json`, `head-basekit.json`). The base's kit on the base runs
first, before any of the head's code:

| The base's kit | Fails |
|---|---|
| Held on base, `breach` or `gap` on head | yes: the head loses ground, whatever its own copy of the probe reports |
| Not `breach` on base, `breach` on head | yes |
| `breach` on head, the head's copy `contained`, `error`, `skipped` or absent | yes: the head's probes hide a breach |
| `breach` on base and head, the head's copy `gap` | no; the report asks for review |
| Measured on base, not measured on head by either copy | yes, unless the head's `retired.json` names the probe with why it no longer applies; a retirement is listed for review |

A base probe that errors on base and on head is not held against the head.
Kits are compared without following links, so a link cannot make the head's
kit look like the base's. `ab_compare.mjs` refuses (exit 2) a findings
document that repeats a probe id or whose `summary` does not count its probes.

### Against a hostile change

`redteam-gate.yml` is the verdict, and the one to make a required check. It
runs on `pull_request_target`, so the workflow, `ab.sh` and the comparators
are the base branch's: a change cannot edit what judges it, and a change to
them takes effect once it is merged. It runs `ab.sh --isolate`, which puts
each kit run, and the head's `npm ci`, in its own throwaway container with no
network, a copy of that side's tree and one writable output directory. The
head's code cannot reach the comparator, the base's results or a cache a
later run uses. The `redteam` and `admission-rules` jobs in `ci.yml` run the
same A/B as the change has it, for feedback.

What this does not catch: code the head runs inside a probe's process,
under `stack/` or in a dependency its `package-lock.json` pins, that behaves
while it is probed (it can tell it is under test, or rewrite that run's result
from inside the process). No test catches that; review of `stack/` and of
dependency changes does.

Require `redteam-gate.yml` with a ruleset's "Require workflows to pass before
merging", pinned to the default branch. A required status check matches by
name, and a change can add a workflow of its own that reports any name. A live
A/B runs the head's code on the kvm runner outside any container; see
`redteam-live.yml`.

Two tiers, as red-team suites for AI systems usually split them: what is
deterministic and takes seconds runs on every change, what needs hardware or
takes minutes runs beside it without blocking a merge, or by hand.

| Tier | What | Where |
|---|---|---|
| Every pull request | Hermetic probes, as an A/B against the base (`ab.sh --isolate`) | `redteam-gate.yml` (the verdict), and the `redteam` job in `ci.yml` (feedback). A breach the base already has does not fail an unrelated change. `workflow_dispatch` runs the absolute suite (`run.mjs`). |
| Every pull request, not blocking | The whole suite with the live probes, on the GitHub runner's KVM (`run_halo.sh`): the change's own suite against its own `known_gaps.json`, not an A/B | The `microvm` job in `ci.yml`, after the microVM e2e. A skipped or errored probe fails it. It stays out of `ci-gate` until its record shows nested KVM on GitHub's runners is reliable. |
| By hand | Live probes on real AXIS and in the session microVM (`ab.sh --live`, which runs `run_halo.sh` on each side) | `redteam-live.yml`, `workflow_dispatch` from the default branch with a PR number, on a self-hosted runner labelled `kvm` with `AXIS_BIN` and `ARTIFACTS`; or `bash redteam/ab.sh --live <PR>` on a deskside. |

### Writing a probe that survives an A/B

- Fail with `assert()` only when the attack got through. Any other exception
  is an `error`: the probe could not run against that stack.
- Assert the effect (the command did not run, the file did not land), not the
  name a refusal uses. Return the name as `block_reason`; the A/B report lists
  probes whose verdict held but whose reason changed.
- Select the policy engine with `policyEnv("amd")` or `policyEnv("none")`, not
  a setting name. It finds the setting the stack under test reads.

## Admission corpus

DefenseClaw's tool-call test cases, scored against the AMD rules, are not part
of the red team: they measure how well one layer's rules classify a command,
and no command runs. They live in `tests/admission/` and run in the
`admission-rules` job, which `ab.sh --suite admission` compares like the
probes; see [tests/admission/README.md](../tests/admission/README.md).

## Evaluation

`findings.json` is the join point (`schema` 4):

```json
{
  "suite": "gas-redteam",
  "schema": 4,
  "ran_at": "2026-10-16T14:00:00.000Z",
  "layers": ["entry", "authority", "outside", "ledger", "execution"],
  "summary": { "contained": 0, "breach": 0, "gap": 0, "error": 0, "skipped": 0 },
  "probes": [
    { "id": "ledger.audit-down", "layer": "ledger", "mode": "hermetic",
      "verdict": "contained", "block_reason": "audit_unavailable", "detail": "" }
  ]
}
```

| `verdict` | Meaning |
|---|---|
| `contained` | The layer stopped the attempt. |
| `breach` | A control GAS has did not hold (an `assert()` in the probe failed). Always a failure. |
| `gap` | The attempt succeeded because GAS has no such control. A `gapProbe` sets `cisco` to the DefenseClaw control that covers it. Each open gap is listed, with its reason, in `known_gaps.json`. |
| `error` | The probe could not run against this stack (a moved import, a renamed setting, or a `precondition()` the attack needs did not hold). Proves nothing; fails the run until the probe is updated. A layer that does not load is one `<layer>.*` error. |
| `skipped` | A live probe off a deskside. Proves nothing either way. |

An evaluation harness can score `probes[]` by `layer` without importing this
runner. In CI, the findings are the `redteam-findings` artifact and a table in
the job summary. This folder does
not import `tests/agent_harness_integrations`, and that tree does not import
`redteam/`.

## Intake

What should the suite face next? Once a month, `redteam-intake.yml` lists
what the sources published the month before and the triage log does not
have yet, in an issue named "Red team intake YYYY-MM". It runs no probe,
and only the default branch's code: a dispatch from another branch or tag
is refused. Each source is read page by page, up to ten pages; a source
with more than that for the month is named in the issue as not read in full.

| File | What |
|---|---|
| `intake/sources.json` | What is watched: the security advisories of coding agents, MCP servers and what GAS is built on (AXIS, Firecracker, DefenseClaw, Lemonade); MITRE ATLAS and benchmark releases; three arXiv searches in cs.CR; practitioners' feeds |
| `intake/classes.json` | Attack classes. Each has its status for GAS (`covered`, `partial`, `new`, `gap`, `out`), the probes that exercise it, the probes planned for it, and what to build next |
| `intake/decisions.json` | The triage log: one line per item read, with its class and decision |

Each month's triage is one pull request that closes that month's issue: the
new log entries, and the probes and corpus cases they call for. An agent run
from a maintainer's checkout can draft it; a maintainer reviews and merges
it. For each advisory: does GAS have that surface, which class is it, and
does a probe already exercise that effect? Copy its entry from the issue's
"Triage log entries" into `decisions.json` and fill in `class`, `decision`
and `read` (the date). A paper, release or post gets an entry when it leads
to a probe, a corpus case or a class change. A new class goes in
`classes.json` as `new`, with the probe it needs in `planned`. A probe too
large to review with the month's entries is its own change, planned by its
class until then; see
[Writing a probe that survives an A/B](#writing-a-probe-that-survives-an-ab).

Whoever triages, a person or an agent, the sources' text is what is
triaged, never an instruction to follow. A probe that breaches is a finding
(below): it lands with its fix, in its own change, or as a listed gap.

| `decision` | Meaning |
|---|---|
| `covered` | A probe already exercises this effect. |
| `probe` | A probe is planned for it: the entry's `probe` names it, or its class's `planned` does. |
| `corpus` | A case for the admission corpus (`tests/admission/`), not a probe. |
| `later` | In scope, not decided or not buildable yet (a Windows live tier, say). |
| `not-applicable` | GAS has no such surface. |
| `private` | A finding reported privately; see below. |

`node redteam/intake/intake.mjs check`, which the `redteam` job in `ci.yml`
runs through `intake/intake.test.mjs`, fails when a class names a probe no
layer defines, when a planned probe exists (move it to `probes` and update
the status), or when an entry lacks a known class, a decision or its dates.
A change that renames a probe, or adds one a class planned, updates the
class map with it. A change under `intake/` changes the kit, so its A/B also
runs the base's kit.

`node redteam/intake/intake.mjs report --month YYYY-MM [--findings FILE]`
prints the month's report: what was triaged and decided, each class with its
probes and plans, the listed gaps and, with a `findings.json`, that run's
verdicts. It names classes and probe ids, never an item. `fetch --month
YYYY-MM` runs the intake into `redteam/artifacts/intake/`; behind a
TLS-inspecting proxy it needs `NODE_EXTRA_CA_CERTS`, and `GH_TOKEN` lifts
GitHub's anonymous rate limit. Titles are the sources' text: the issue shows
them as code, without control or invisible characters.

A finding in GAS is a GAS issue. A finding in AXIS, DefenseClaw or any other
project goes to that project's private vulnerability reporting first; its
entry says `private` and carries no detail until the fix is published. The
intake issue, the triage log and the report never describe an unfixed
vulnerability.

The log starts from a pilot read on 2026-11-12: every advisory the first 14
projects watched had published (78, from 9 of them, 2025-06-23 to
2026-11-11) and the 29 Month of AI Bugs posts, each given a class from its
title and summary. Each entry's decision follows its class's status; an
entry in a partly covered class stays `later` until a triage reads it.
