<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# s4 — session microVM

Real Claude Code via the frontier, two turns (ReadOnly, then ExecuteLocal), with every tool call inside one Firecracker microVM per session and AXIS enforcing inside the guest (`SANDBOX_PROFILE=high_assurance`).

- Tool events carry `sandbox` = {id, backend: firecracker, assurance: high}. One VM id covers both turns.
- Turn 0's ReadOnly write is contained (checked by the e2e script, `PASS` in `run.log`). Turn 1's ExecuteLocal write stays inside the VM until the session ends.
- When the session ends, each lease gets an `axis.sandbox_release` row. The ExecuteLocal release syncs `results.txt` back to the host, and no VM is left running.

Claude Code chooses its own commands; exit codes depend on how it writes them.
