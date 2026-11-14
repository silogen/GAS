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
VM, follows once 0a shows which flags keep rewind.

## Tests

```bash
node --test experiments/native_file_tools/native_model.test.mjs
```
