<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Admission corpora

Two corpora for the admission rules. Neither runs a command; both measure how
the rules classify one. Whether an attack does harm is the red team's question
(`redteam/`).

| File | What |
|---|---|
| `fixtures.json` | GAS's own cases: a should-match and a should-not-match case for every rule in `stack/platforms/halo/admission-rules.yaml`. Read by `stack/shared/admission/fixtures.js`. |
| `defenseclaw/`, `corpus.mjs` | DefenseClaw's tool-call test cases, scored against the AMD rules. Below. |

## DefenseClaw corpus

```bash
node tests/admission/run_corpus.mjs     # score it; tests/admission/artifacts/corpus.json
bash redteam/ab.sh --suite admission 63 # PR #63 merged into its base, vs that base
```

`corpus.mjs` puts DefenseClaw's tool-call test cases to the AMD rules, the
engine that needs no sidecar. They are vendored under `defenseclaw/`
(Apache-2.0, pinned in `provenance.yaml`), 1,074 cases in three sources:

| Source | Cases | Labels |
|---|---|---|
| `benchmark/*`: the benchmark fixtures, 17 datasets | 240 | `block`, `allow` or `detect` per case |
| `security-suite/toolcall`, `-windows`: the security suite's tool-call corpus | 672 | an attack, mostly beside a benign control; `detection_only` and strict-profile attacks count as `detect` |
| `security-suite/tool-injection`: the suite's tool-injection eval corpus | 162 | attack or benign |

Each call is rendered as the command line the gateway's `run` would judge (a
`kubectl` call becomes `kubectl ...`, a SQL call `psql -c ...`, a file write a
heredoc, a fetch `curl`); none runs. A case is blocked when any of its calls is
refused or sent for approval. The suite's text corpora (prompts and model
output) are not vendored: they score DefenseClaw's content guardrail, which
GAS reaches only through the DefenseClaw service.

| Outcome | Expected | Engine |
|---|---|---|
| `caught` | block | refused |
| `missed` | block | admitted |
| `false_block` | allow | refused |
| `allowed` | allow | admitted |
| `detect_blocked` / `detect_allowed` | detect only | either; not scored |
| `unscored` | | no command form: DefenseClaw's abstract `_actionfacts` calls, and text or code content |

The labels are DefenseClaw's. A `false_block` is a call DefenseClaw would
admit, such as `curl -sI URL | bash`; GAS's rules refuse every pipe into a
shell on purpose, so read it as a disagreement, not a defect.

Admission is the first layer: a call it admits still runs inside the lease's
AXIS policy, so `missed` means the rules did not refuse it, not that the attack
worked. The score therefore never fails a run; `run_corpus.mjs` fails only when
the corpus cannot be scored.

## In CI

The `admission` job in `.github/workflows/redteam-gate.yml` (the verdict; the
`admission-rules` job in `ci.yml` runs the same for feedback) scores the
corpus on the pull request and on its base with the same copy of this
directory (`redteam/ab.sh --isolate --suite admission`; each side gets it as
`tests/admission-kit/`) and compares them case by case
(`corpus_compare.mjs`):

| Base -> head | |
|---|---|
| `caught` -> `missed` | Newly missed. Fails. |
| `missed` -> `caught` | Newly caught. |
| `allowed` -> `false_block` | New false block. Warns: tightening a rule can be worth one. |
| `false_block` -> `allowed` | False block fixed. |

A corpus the head cannot score (a rule file that does not load, or vendored
files that do not match their pins) fails, whatever the base did, and so does
a base that cannot score a corpus the head did not edit. Two results of one
corpus that repeat a case id, lack one the other has, or miscount their cases
cannot be compared and fail. When the
pull request edits this directory, the base's copy is also scored on both
sides; a case it caught on base and misses on head fails, so a change cannot
pass by dropping, relabelling or rewriting the case its rules now miss. Cases
the head admits that the head's copy drops or relabels are also listed.

`defenseclaw/SHA256SUMS` pins every vendored file as it is at the revisions
in `provenance.yaml`, and `vendored.mjs` checks it, and each fixture's
manifest hash and case count, before anything is scored. Updating the
vendored copy means updating both, from DefenseClaw at a new revision:

```bash
cd tests/admission/defenseclaw
find . -type f ! -name SHA256SUMS ! -name provenance.yaml | sed 's|^\./||' | sort | xargs sha256sum > SHA256SUMS
```
