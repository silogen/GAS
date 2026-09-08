<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# State isolation (M1.1)

D3 ensures a drained root cannot continue acting. M1 ensures the effects and
state left behind by that root cannot silently become visible to an unrelated
root. AXIS contains execution, D3 controls authority, and M1 isolates state.

```
AXIS = can this syscall happen?
D3   = can this authority continue?
M1   = can this state be shared?
```

Three different questions.

## What AXIS already does

AXIS stops a running action from doing something dangerous.

```
Agent A
tries to write outside allowed path

AXIS
-> deny syscall
```

or

```
Agent A
tries network access

AXIS
-> deny
```

That is containment of the current execution. A Landlock-unopenable path stays
`allow` + `command_error` / `sandbox_error`. It is not `cross_lease_state`.

## What D3 does

D3 answers: may this authority continue acting?

```
revoke(L-A)

next renew
-> refuse

new work
-> refuse
```

That is authority control. It does not hide files A already wrote.

## What M1 adds

M1 answers: can state created by one authority root be seen by another
authority root?

```
L-A writes:
cache/L-A/memory.db
```

Later:

```
L-B reads:
cache/L-A/memory.db
```

Nothing about D3 prevents that. Even if `L-A = DRAINING`, the file may already
exist.

The leak is not "A is still acting." The leak is "A left something behind. B
can see it."

Without M1, a shared namespace exists. With M1 there is no shared namespace:
B has no path that names A's state unless A explicitly created an envelope
whose audience is inside A's lease cone (A + descendants). L-A cannot declare
share to sibling root L-B. A child cannot share up to its parent.

Halo `{tmpdir}` in the AXIS policy is still a shared host tmp. Durable state
in this increment is the lease workspace. Do not overclaim tmp isolation.

## What this run proves

1. **Confidentiality** — L-A writes `memory.db`. L-B cannot name it.
2. **Integrity** — L-B writes `poison.db`. L-A cannot consume it.
3. **Declared share** — L-A may project into `L-A-child`'s inbox. The child
   names an object in its own tree, not a path into L-A.
4. **Undeclared gateway share** — L-A → L-B and child → parent are
   `admission.decision=refuse`, `reason=cross_lease_state`.
5. **Leftover after drain** — revoke(L-A) does not delete the file. L-B still
   cannot name it.

`admission.evidence[]` stays `[]`. Schema stays 1.2.

## Run

Door stamp required. From `stack/`:

```bash
export ATTESTATION_CHOKEPOINT=verified
node scripts/state_isolation_demo.mjs ./artifacts/state-isolation
python3 scripts/query_refusals.py ./artifacts/state-isolation/audit.db --lease L-A
```

Bar: `state isolation: PASS`. Halo `RUN_CC=0` stays **13/0**; this script is
not a 14th check.
