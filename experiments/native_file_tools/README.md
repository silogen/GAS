<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Native file tools: Phase 0 checks

P1-4 in the 12 Nov priorities: native Read, Edit and Write held by the gateway
still run as the harness uid, with no per-call sandbox. The plan answers it
with a staging copy of the lease (the view) that Claude Code's own file tools
edit, and a commit that writes each change into the lease through GAS's own
write path, only when it matches an announced call the policy allowed. Before
any of that is built, Phase 0 checks the assumptions it rests on, on Halo.
These scripts are those checks; nothing here changes the gateway.

## Check 0a: is rewind reachable under the launch's flags?

Rewind is the main reason to bring the native tools back, and it lives only in
Claude Code's own interface. The interactive launch
(`axis_guest_claude_tty_argv` in `stack/scripts/tool_gating.env.sh`) runs
Claude Code with `--bare`, which offers the model no built-in tools at all
(`tests/agent_harness_integrations/claude_code/HOOK_EVALUATION.md`). So the
check compares four sets of flags, on each Claude Code version:

| Variant | Flags |
|---|---|
| `launch` | the launch's own: `--bare --mcp-config F --strict-mcp-config`, the file tools allowed |
| `bare_tools` | the same plus `--tools Read,Edit,Write` |
| `hook_safe` | no `--bare`: `--setting-sources "" --strict-mcp-config --mcp-config F --tools Read,Edit,Write` |
| `plain` | the file tools allowed, nothing else (a control) |

For each one, `rewind_probe.py` starts Claude Code on a pseudo-terminal
against `native_model.mjs`, a scripted model that turns a typed directive into
a Read and an Edit. It then:

1. checks the Edit changed the file;
2. opens the rewind menu (a double Escape, then `/rewind`);
3. picks "Restore code" and checks the file is back;
4. sends one more prompt, rewinds the conversation to before the first, and
   compares the next request's message count with the one before.

It records the tools each request offered, the files Claude Code wrote in its
config directory (checkpoints) and in the working directory, and any
first-run dialog it met.

```bash
bash experiments/native_file_tools/check0_rewind.sh /tmp/native-files-check0
```

Each version is installed under its own prefix in
`$HOME/.cache/gas-native-files` (never globally) the first time. Each run
leaves `result.json`, the terminal's raw output, the model's request log and
every screen the probe acted on under `OUT/<version>/<variant>/`.

Check 0b, the same menu through the session door's terminal in the session
VM, is a step of `stack/scripts/halo_claude_terminal_e2e.sh` T3.

## Batch B: the other host checks

`check_batch_b.sh OUT` runs, on each Claude Code version with the launch's
flags:

| Check | Question | Script |
|---|---|---|
| 1 | Do Grep and Glob start a process, which the harness profile refuses? | `probes.py tools` |
| 2 | Does a native Edit run while an MCP call from the same response runs? | `probes.py parallel` |
| 4 | After a change made outside Claude Code, which content does "restore code" leave, and what does the next request tell the model? | `rewind_probe.py --external` |
| 5 | Does the commit's check (`edit_check.mjs`) accept Claude Code's own Edit and Write on awkward input, and refuse a planted line? | `probes.py edits` |
| 8 | Does `/compact` carry an earlier edit as blocks or as text? | `rewind_probe.py --compact` |
| 9 | Does Claude Code wait 150 s for an answer, with ping events and without? | `probes.py hold` |
| 11 | Is a project `.mcp.json` ignored under `--strict-mcp-config`? | `probes.py mcpconfig` |

And once, with no Claude Code: check 7's Landlock write rule through a bind
mount, in a user and mount namespace (`probes.py landlock`), and check 12's
change-time granularity (`probes.py timestamps`).

## Tests

```bash
node --test experiments/native_file_tools/native_model.test.mjs experiments/native_file_tools/edit_check.test.mjs
```
