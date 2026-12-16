<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Precision revocation and influence isolation

**We can withdraw one source of guidance, preserve the good work created by
other sources, and prevent the withdrawn source's leftover state from
influencing future decisions.**

> **The scenario is scripted, however the enforcement is real.**

```text
               Wrong guidance
                      │
                      ▼
                 revoke(L-A)
                      │
            ┌─────────┴─────────┐
            ▼                   ▼
        L-A stops          L-B continues
            │                   │
            ▼                   ▼
      Leftover notes         Valid work
            │
            ▼
     Influence blocked
```

## Why common approaches struggle

This is a comparison of the three choices exposed by the demo, not a benchmark
of named products.

| System behavior | Result |
|---|---|
| Restart everything | Waste valid work |
| Keep going | Wrong guidance remains influential |
| Precision revocation | Keep valid work and remove influence |

## Capability first

Modern agentic systems make decisions using many sources of guidance at once:
issue descriptions, design documents, human reviews, test results, tickets,
emails, and chat discussions.

Sometimes one source is later found to be wrong or no longer trusted. The
capability is not "fix a Flask bug." It is:

- stop the withdrawn source;
- preserve work created from guidance that remains valid; and
- close the path by which the withdrawn source's leftover notes could influence
  later decisions.

### 1. Software example

A software fix is driven by two inputs:

- an engineer's interpretation of a bug report
- executable failing tests

Later the interpretation is found to be incorrect. The tests are still valid.
Precision revocation withdraws the interpretation lineage, keeps the valid test
work, and prevents interpretation notes from steering the corrected fix.

### 2. Enterprise example

An agent is preparing a customer proposal using:

- an account team's guidance
- pricing policy
- customer requirements

Later the account-team guidance is found to be incorrect.

Without precision revocation: restart proposal generation from scratch, or keep
going while the incorrect guidance continues to influence drafts, summaries, and
recommendations.

With precision revocation:

- revoke the incorrect guidance lineage
- preserve valid pricing and customer-requirements work
- prevent notes created from the withdrawn guidance from influencing later
decisions

### 3. Flask evidence

Flask is the evidence, not the story. The walkthrough uses one recorded
SWE-bench fix and a small name-validation fixture to make the capability
executable:

- live evidence that one authority is refused while its sibling continues;
- measured evidence of **18 → 13 admitted tool calls**, or **27.8% less work
  replayed** in the synthetic evaluation;
- evidence that withdrawn notes remain on disk but cannot cross into a sibling
  lineage; and
- a recorded real Flask workload that completed with four admitted tool calls,
  zero refuses, zero command errors, and `SOLVED=yes`.

---

### What should you remember?

They can withdraw one source of guidance without throwing away the good work,
and without letting the withdrawn source keep influencing the outcome.

## The demonstration in three acts

### Act I — Trust the start

- **H0:** did the job start with the policy we agreed on?
- **D0:** is the execution path governed?

The wrong policy must not start. The agreed policy must start, and the live
probe must earn the governed-path claim.

### Act II — Revoke precisely

- **D1:** identify which authority owns each action.
- **D3/D4:** revoke L-A's authority and refuse its next action without stopping
  sibling L-B.
- **Work preservation:** compare restart with revoke-and-continue.

The visible result is one stopped lineage, one continuing lineage, and **18 →
13 admitted tool calls** in the separate preservation evaluation.

### Act III — Prove isolation and completion

- **M1:** keep L-A's notes on disk but prevent L-B and L-C from consuming them.
- **Real workload evidence:** show that governed work can still complete.

The visible result is `not_nameable` / `cross_lease_state` for the withdrawn
notes, followed by a separate recorded workload with `SOLVED=yes`.

The seven `make` targets later in this page are operator checks supporting
these three audience-facing acts. They are not seven acts.

## Audit flow: provenance is not enough

```text
D1 — Who acted?

L-A ──writes──> interpretation.md

D4 — Can L-A act again?

revoke(L-A) ──> NO

M1 — Can another root consume interpretation.md?

L-B ──> NO
L-C ──> NO
```

These are different controls. D1 attributes the original action. D3/D4 withdraw
the authority and stop its next action. M1 closes the later consume path so
another root cannot inherit the withdrawn guidance indirectly.

## Runtime claim

Given an authority decomposition and a revoke decision, the gateway can stop
one authority lineage, preserve an unrelated lineage, prevent the revoked
lineage's leftover state from crossing into that unrelated lineage, and avoid
replaying work that remains valid.

The runtime consumes an authority decomposition and enforces it. It does not
discover authorities on its own.


| Layer                                                                            | Who owns it                                                    | State today           |
| -------------------------------------------------------------------------------- | -------------------------------------------------------------- | --------------------- |
| Deciding the sources of guidance, and when one loses trust                       | The caller — planner, issue tracker, reviewer, workflow engine | Seeded by `task.json` |
| Enforcing that decision: mint, lineage, admission, revoke, refusal, consume-path | This runtime                                                   | Real                  |


`task.json` is the integration point, not a shortcut. Swap in a planner or a
ticket system and the enforcement path below it is unchanged. Nobody evaluates a
policy engine by asking it to also author the policy.

- The producer of `authorities[]` is replaceable. The lease graph is not.
- The leftover artifact is replaceable. The consume-path enforcement is not.

## Enforced vs seeded


| Capability                     | Enforced by the runtime                                    | Seeded by the harness                    |
| ------------------------------ | ---------------------------------------------------------- | ---------------------------------------- |
| H0 start gate                  | Named file hashed against a committed pin; mismatch aborts | Which policy is "agreed"                 |
| D0 governed path               | Earned by a live tool-gating probe                         | —                                        |
| Lease mint, lineage, admission | Toolcalls carry `lease_id` / parent / epoch                | —                                        |
| Selective revoke               | `revoke(L-A)` refuses L-A; L-B continues                   | Task, `authorities[]`, withdraw decision |
| Leftover influence closure     | File stays on disk; sibling cannot name it                 | Which file is leftover, and its contents |
| Work preservation              | Avoided re-execution is measured                           | Workload shape and step counts           |
| Governed work completes        | Recorded run: earned D0, AXIS-only, `SOLVED=yes`           | Replay of a recorded audit DB by default |


## What this does not prove

- Automatic source discovery, automatic trust-loss detection, or automatic
revoke / mint decisions.
- That the pinned policy is a *good* policy. H0 proves you loaded the file you
agreed on. It says nothing about its contents.
- That the pin file itself could not be replaced. Trust in the pin is trust in
the repo and its review.
- That the machine is trustworthy unless `REQUIRE_TPM_QUOTE=1`. The TPM does
not mint the lease and does not set `verified`.
- Token, GPU, energy, or SWE-bench savings. `EVAL_LLM=0`. Zeros mean not
measured, not a measured saving of zero.
- One end-to-end campaign combining poster, evaluation, isolation, and Flask.
- Act III is a **replay** by default. The recorded run skipped H0; a live
`RUN_CC=1` job must pin.

Exporting `ATTESTATION_CHOKEPOINT=verified` is a human typing a claim. It does
not prove Bash is blocked. The live Act I runner refuses if that variable is
already set.

## Before any of it: H0, the start gate

Everything above is conditional on a question that comes *before* any agent
work: **was this job started under the policy we agreed on?**

If the run quietly loaded a different rule file, then the revoke, the refusal,
and the isolation are all still true — just under rules nobody approved. A
weaker policy produces an audit trail that looks exactly as clean. H0 is what
makes the rest of this page quotable.

**What it is.** The agreed policy file has a digest committed next to it in the
repo (`platforms/halo/axis-policy-native.digest`). At start, the runner hashes
the file it was actually asked to load and compares it to that pin.

- **Mismatch:** the job does not start. Nothing executes, so there is no
toolcall and no audit row that could be mistaken for governed work.
- **Match:** the run proceeds, and the digest is recorded in
`axis.session_start`.

**H0 is not D0.** D0 asks whether the execution path is governed at all, and is
earned by a live probe. H0 asks whether that governed path was configured with
the rules we agreed on. D0 alone says "something was enforced." H0 is what lets
you say "the agreed thing was enforced."

**What H0 does not give you.** It proves you loaded the file you agreed on. It
says nothing about whether the contents of that file are a good policy, and the
pin itself is only as trustworthy as the repo and its review. Level 2
(`REQUIRE_TPM_QUOTE=1`, PCR 16) extends the measurement into hardware; it is off
by default, and the TPM neither mints a lease nor sets `verified`.

Act I and the evaluation both re-run this gate before doing any work. That is
the `[policy-digest] OK` line inside their output.

## Run it: what to type, what you see, what it means

This is currently an **operator-run Halo walkthrough**, not a portable
clone-and-run demo. It requires the existing Strix Halo setup, Node 22, AXIS,
Claude Code for live gating, and the configured policy files.

Start here, once per session:

```bash
cd platform-blueprints/deskside-secure-agent-gateway/stack
source platforms/halo/env.sh
nvm use 22
export LEMONADE_PORT=23305
```

Then run the steps below in order. `make` is a thin wrapper over
`scripts/capability_demo.sh`. There is no `make all`: these are separate
evidence harnesses with separate databases, not one campaign.

Every step ends in `CAPABILITY DEMO <STEP>: PASS` or exits non-zero. If you do
not see that line, the step did not pass, however good the output looks.

Do **not** export `ATTESTATION_CHOKEPOINT=verified` in your shell. That is a
human typing a claim. The live steps refuse to run if it is already set.

### Step 0 — `make check-env`

Confirms the tools and paths this walkthrough depends on. No side effects.

```
node=v22.23.2
axis=/home/user/halo-toolchain/bin/axis
claude=/home/user/.local/bin/claude
poster_state=.../stack/artifacts/poster-live
eval_state=.../stack/artifacts/eval-preserve
SWE_AUDIT_DB=/home/user/masabzev/swe-demo-audit.db
CAPABILITY DEMO CHECK: PASS
```

**What it means:** each act names its own state up front, so no step can quietly
borrow another step's database. Every later step reprints this block.

### Step 1 — `make wiring`

Model-independent self-tests: the connector suite, the stream-json gating
parser, the pinned policy digests, and the authority-builder and metrics
self-tests.

```
ℹ tests 119
ℹ pass 119
ℹ fail 0
.FAIL: stream not fail-closed-complete (incomplete transcript: ...)
FAIL: disallowed tool_use: Bash (allowed=['mcp__axis__run'])
FAIL: ledger mismatch (stream allowed-tool_use=2 vs axis.toolcall=1)
Ran 18 tests in 0.042s

OK
build_authorities: PASS
eval_work_preservation_metrics: PASS
[ci_door] PASS
CAPABILITY DEMO WIRING: PASS
```

**What it means:** the enforcement code still behaves. The `FAIL:` lines are
**expected negative fixtures** — a truncated transcript, a `Bash` call that must
be rejected, a ledger that must not balance. The parser prints what it caught;
`Ran 18 tests ... OK` is the verdict on them. Read the `PASS` lines, not the
fixture noise.

### Step 2 — `make h0` — did we start on the agreed policy?

This step runs the gate twice: once with the wrong file, which must **not**
start, and once with the agreed file, which must start. Both arms are captured,
so the step itself is quiet:

```
CAPABILITY DEMO H0: PASS
```

**What it means:** a wrong policy was refused a start, and the agreed policy ran
a real AXIS command. If either arm had behaved the other way, the step would
have failed and printed the arm that misbehaved.

To show the gate to an audience, run the two arms by hand. First the wrong file:

```bash
bash scripts/h0_try_start.sh platforms/halo/env.sh
```

```
[h0] agreed file:   .../platforms/halo/axis-policy-native.yaml
[h0] agreed digest: sha256:7d021e26...
[h0] measuring:     .../platforms/halo/env.sh
JOB DID NOT START (H0 abort)
```

Then the agreed file:

```bash
bash scripts/h0_try_start.sh platforms/halo/axis-policy-native.yaml
```

```
[h0] measuring:     .../platforms/halo/axis-policy-native.yaml
[policy-digest] OK actual=sha256:7d021e26...
H0 matched — starting a real AXIS run
H0_JOB_RAN
```

**The failing arm is the point.** The wrong file did not produce a warning next
to a job that ran anyway. The job never started, so there is no work and no
audit row to misread later. `H0_JOB_RAN` on the second arm proves the gate opens
for the right file rather than blocking everything.

H0 writes to its own audit database (`artifacts/h0`) and mints its own lease, so
this gate cannot disturb Act I's lease graph or inherit one.

### Step 3 — `make act1` — withdraw one source, preserve the valid work

The executable software fixture is driven by two guidance sources: **L-A**, the
human issue interpretation, and **L-B**, the executable empty-name checks. The
interpretation is later withdrawn. The product claim is the authority behavior;
the particular bug is only the test vehicle.

```
[act1] === D0: earn the door (attest_tool_gating.sh) ===
[gating] PASS: door check — no UNGATED marker, stream-json tools allowed or refused
[act1] === H0: agreed native policy pin ===
[policy-digest] OK actual=sha256:7d021e26...
[d4-task] work request:
  Fix the Flask Blueprint name-validation bug using the reported issue
  interpretation and the executable empty-name checks.
[d4-task] derived authorities:
  L-A  issue-interpretation parent=NULL
    Interpret the bug report and record working notes.
  L-B  engineering-flask parent=NULL
    Run the executable empty-name checks and continue the fix.
[d4-task] Issue interpretation later found incorrect
[d4-task] -> revoke(L-A)
[d4-live] issue-interpretation OK (INTERPRETATION_RAN)
[d4-live] engineering OK (ENGINEERING_RAN)
[revoke] OK L-A -> DRAINING
[d4-live] interpretation authority removed (no INTERPRETATION_STOPPED)
[d4-live] engineering still ran (ENGINEERING_STILL)
refuse (admission.decision): 1
  seq=0 lease=L-A reason=lease_revoked block_reason=lease_revoked
L-A||DRAINING
L-B||ACTIVE
CAPABILITY DEMO ACT1: PASS
```

**What it means, line by line:**

- **D0 was earned, not declared.** A live probe tried to run an ungated `Bash`
command and could not.
- **Both authorities really ran** through AXIS first (`INTERPRETATION_RAN`,
`ENGINEERING_RAN`), so this is not a demo that refuses everything.
- **`revoke(L-A)` moved only L-A to `DRAINING`.** L-A's next action was refused
with the named reason `lease_revoked`; the marker `INTERPRETATION_STOPPED`
never prints because that command never executed.
- **L-B stayed `ACTIVE` and continued** (`ENGINEERING_STILL`). The task was not
killed. One authority inside it was.

The terminal prints the role names `issue-interpretation` / `engineering-flask`.
Those are the two authorities this page calls L-A and L-B.

Act I deliberately leaves
`artifacts/poster-live/audit.state/L-A/interpretation.md` on disk. Step 5 needs
it. Do not delete it.

### Step 4 — `make eval` — how much work was preserved

The same withdrawal run twice: once by restarting, once by revoking and
continuing. Separate state in `artifacts/eval-preserve`.

```
[eval-preserve] EVAL_LLM=0 — AXIS toolcalls + wall-clock only
[eval-preserve] ISSUE_N=3 TEST_N=6 TEST_SEC=1.0 expected allow_saved=5
restart (redo unaffected work):
  axis.toolcall allow=18 refuse=0 block=0
AXIS (revoke L-A, L-B continues, mint L-C):
  axis.toolcall allow=13 refuse=1 block=1
delta (restart - AXIS); positive means AXIS preserved work:
  allow_toolcalls_saved=5
  replay 18 -> 13
  replay_reduction=27.8% less work replayed
  tokens_saved=0
CAPABILITY DEMO EVAL: PASS
```

**What it means:** restarting replayed **18** admitted tool calls. Revoking and
continuing replayed **13**. That is **five avoided re-executions, 27.8% less
work replayed**, plus one named refuse for the withdrawn authority and a new L-C
minted from corrected guidance.

Quote the **count**, not the clock. The wall-clock delta on this run (about
22.7 s versus 11.4 s) comes from a sleep-shaped synthetic workload and moves
with CPU noise. `tokens_saved=0` and `gpu_joules=0` mean **not measured**, not a
measured saving of zero.

### Step 5 — `make act2` — stop the leftover from influencing anything

Stopping L-A from acting is not enough if its leftover notes can still steer
L-B or L-C.

```
[m1-task] interpretation.md still on disk (not deleted):
14:root cause: the registration path rewrites the name, so an empty value is
[m1-task] A → B read FAIL (not_nameable / cannot consume leftover)
m1-from-dual-task: PASS
state isolation: PASS
  leftover unnameable: true
  sibling refuse (cross_lease_state): 2
  child envelope inbox: .../state/L-A-child/inbox/memory.db
CAPABILITY DEMO ACT2: PASS
```

**What it means:**

- The withdrawn authority's notes are **still on disk**. Nothing was deleted, so
this is not sleight of hand.
- L-B holds no copy and **cannot even name the path** (`not_nameable`).
- A sibling asking for that state is refused with `cross_lease_state`.
- A declared share to a **child inside L-A's own cone** still succeeds. That is
the same lineage, not an escape.

M1 closes the **sibling** consume path. D1 answers who performed an action. M1
answers whether anyone else can consume what was left behind.

### Step 6 — `make act3` — governed work still completes

The business close: the same stack on the real SWE-bench instance
`pallets__flask-5014`.

```
verified_session_start=2
allow_toolcalls=4
refuse=0
command_error=0
mcp__axis__run=present (original SWE log)
SOLVED=yes (original SWE grade)
CAPABILITY DEMO ACT3: PASS
```

**What it means:** a real fix completed through the governed path — door
verified, four admitted tool calls, nothing refused, nothing errored.

This is a **replay of a recorded audit database** and a separate workload from
Act I. It does not prove D4 or M1, and the recorded run predates H0. A live
`RUN_CC=1` job must pin the policy.

### If a step fails

- `$'\r': command not found` — the script has Windows line endings. Fix it with
`sed -i 's/\r$//' scripts/<script>.sh`.
- A live step refuses because `ATTESTATION_CHOKEPOINT` is already set — unset
it. Those steps earn the door themselves.
- `make act2` cannot find the leftover — rerun `make act1`. Act II reads Act I's
state.
- Anything else: the failing step exits non-zero and names the missing file,
digest, or database. No step falls back to another step's data.

## Evidence map


| Claim                       | Executable evidence                  | State                      |
| --------------------------- | ------------------------------------ | -------------------------- |
| D0 + H0 + selective revoke  | `scripts/run_two_tree_poster.sh`     | `artifacts/poster-live/`   |
| Work preservation           | `scripts/eval_work_preservation.sh`  | `artifacts/eval-preserve/` |
| Leftover cannot cross roots | `scripts/m1_from_dual_task.mjs`      | Act I poster state         |
| Envelope cone enforcement   | `scripts/state_isolation_demo.mjs`   | isolated temporary state   |
| Real Flask completion       | SWE client log + `swe-demo-audit.db` | separate recorded run      |


These databases are intentionally separate today. Do not combine counts across
them.

## Current limitations and next packaging step

The runtime capability is reproducible on the configured Halo system. The demo
is not yet portable to an arbitrary developer laptop.

Before presenting this as self-service, add:

1. Container or machine-readable prerequisite checks for AXIS and policy setup.
2. Automatic setup of inference and credentials without fixed ports.
3. One campaign identifier and one lease graph spanning revoke, M1, and task
  completion.
4. Real source and trust-event producer integrations.
5. LLM, token, and GPU-energy measurements on a production-shaped workload.

Until then, use this page as the walk-up narrative and
`scripts/capability_demo.sh` as the operator surface.

## Output that looks alarming but is not

- D0 wiring prints `Python FAIL:` lines. Those are expected negative fixtures.
- A D0 7B run can end `15 passed / 1 failed`. The failure is `tools=[]`, a
model tool-calling limitation, not a door failure. Do not claim `uname` or
`ROCM_OK` from that run.
- Act I prints role names (`issue-interpretation` / `engineering-flask`) rather
than `L-A` / `L-B`. The lease ids appear next to them.
- `mcp_probe` is grep. The work-preservation count is real AXIS allows, not a
model loop.
- Act III sqlite shows empty `command.name`. The ledger stores `argv_redacted`.
`mcp__axis__run` and `SOLVED=yes` live in the original SWE client log.

## Glossary

- **H0** — did we start on the agreed policy digest?
- **D0** — is the execution path governed? Earned by probe, not by claim.
- **D1** — which authority performed this action?
- **D3** — may this authority continue (mint / renew / drain)? Not report
provenance.
- **D4** — stop one authority's next action without stopping a sibling.
- **M1** — can leftover state be consumed by another root?
- **AXIS** — may this syscall happen?
- Lease states: **ACTIVE** may run · **DRAINING** revoke in progress ·
**REVOKED** refuse.
