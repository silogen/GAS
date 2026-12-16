<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# dashboard

Your sessions in a browser on this machine: each session turn by turn, with
every command and how it ended, what was refused or held and why, the model
calls, the approvals and who answered them, and, at the top, what is waiting
for a person with the command to type. It is what `gas log` prints, kept up
to date every 10 seconds.

```bash
gas dashboard                  # on an installed desk: your sessions, from the gas-audit snapshot
gas dashboard --all            # every user's
cd stack && node dashboard/server.mjs --db "$AUDIT_DB"   # a ledger you run yourself
```

It prints a `http://127.0.0.1:13490/?t=<token>` URL to open (`--port`, or
`GAS_DASHBOARD_PORT`, to change the port).

**Read-only.** The dashboard opens the ledger read-only on each request and
decides nothing: answer what waits with `gas ask` (yours) or `gas approve`
(approvers), where the approver service knows who you are from the kernel.

**Who can see it.** It listens on 127.0.0.1 only. Its data needs the token
it prints, compared in constant time, and a request whose Host or Origin is
not that loopback address is refused, so a web page in the same browser
cannot read it. The page runs under a content security policy with no inline
script, and every value from the ledger is set as text, never as markup. On
an installed desk it reads `/var/lib/gas-audit/audit.db`, which every member
of `gas-audit` can read anyway; it shows only what the ledger keeps (commands
with recognised secrets masked, never prompts or answers).

**How fresh.** The gas-audit snapshot is refreshed after the broker's
checkpoints (every 15 minutes by default, `LEDGER_SNAPSHOT_INTERVAL_MS`) and
when a session stops, so a running session's last minutes may not be there
yet; the header says when the snapshot was taken. A ledger you run yourself
is read as it is.
