<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Two-tree poster (D4)

Control after delegation on a **named tree**. The drain is a **next-check**.
AXIS contains **this syscall**. The watcher (Beat 3) is **not** shown.

Replay verdict triggers revocation.

Replay verdict does not prove detection capability.

The poster demonstrates selective authority withdrawal
after delegation, not Cisco effectiveness.

## What this run proves

Two campaigns, two lease roots, one SQLite file. Same D3 graph as production
(`leases` + `lease_commands`). No `leases.json`.

```
Tree A                         Tree B

L-A                            L-B
└─ L-A-child                   still ACTIVE
                               still admits
revoke(L-A)                    still runs

L-A DRAINING
L-A-child refuse on next renew
```

Reviewer walk (four snapshot fields, no clocks, no session, no OTEL):

- Which lease authorized this call? → `lease_id`
- Which parent delegated it? → `parent_lease_id`
- Why did this subtree stop? → parent `state = DRAINING`
- Why did the sibling survive? → sibling root remained `ACTIVE`
- Which authority generation was active? → `lease_epoch`

1. **Beat 0** — production jobs abort unless `ATTESTATION_CHOKEPOINT=verified`.
   This script does not launch Claude; it refuses to run without that stamp.
2. **Beat 1** — a **replayed** Cisco inspection JSON (`cisco-verdict.replay.json`).
   Catalogue sandbox revoke is their published claim (under two seconds);
   **not independently verified here**. Not a live DefenseClaw feed.
3. **Beat 2** — `revoke(L-A)`. No new steps, no new children.
   `admission.decision=refuse`, `reason=lease_revoked`. Call N already inside
   AXIS would finish (this script has no in-flight process to kill).
4. **Beat 4** — sibling `L-B` keeps `admit` / `allow`.
5. **Beat 3** — watcher + scancel is the **next increment**. Narrate it; do not
   show it as if shipped.

`admission.evidence[]` stays `[]`. Schema stays 1.2.

## Run

Door stamp required. From `stack/`:

```bash
export ATTESTATION_CHOKEPOINT=verified
node scripts/two_tree_poster.mjs ./artifacts/poster
python3 scripts/query_refusals.py ./artifacts/poster/audit.db --lease L-A
```

Bar: `two-tree poster: PASS`. Halo `RUN_CC=0` stays **13/0**; this script is
not a 14th check.

## Honest claims (say these on stage)

- Drain is a next-check, not a mid-call interrupt.
- Cisco half is **replayed**. It keys revoke; it does not prove Cisco detection.
- Heartbeat is honest on the wrapped Halo loop we own; GEAK/Slurm is the watcher.
- `decision=deny` is never emitted.
