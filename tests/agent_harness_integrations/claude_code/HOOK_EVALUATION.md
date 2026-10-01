<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# The optional Claude Code PreToolUse hook: evaluation

**Recommendation.** Keep the hook optional and off by default. Turn it on
(`CLAUDE_HOOK=log`) where you want a second, independent record of what the
harness sent to the connector, with DefenseClaw's opinion of each command, in
its own index. It adds about 1 ms to a tool call at the median, changes nothing
the model sees or the connector decides, and on the pinned Claude Code it
recorded every call.

Don't turn it on by default, and never make it a gate:

- **It depends on Claude Code internals that change between releases.**
  `--bare` turns hooks off, and 2.1.283 kills hooks at session end and can
  register them late. Every Claude Code upgrade has to re-run `launch_modes.sh`
  and `off_vs_log.sh`.
- **It exists only for Claude Code.** The connector's record and admission cover
  every harness.
- **As a judge, DefenseClaw is the weaker engine.** 0.8.10 (observe mode, regex
  rules) refuses 8 of the corpus's 16 dangerous commands, against the AMD
  engine's 14, and holds none of the 3 that need approval.
- **As a gate, it would fail open and cost more.** A killed or slow hook lets the
  call through, and a synchronous hook adds about 70 ms to every call.

**Setup.** The tests ran on halo2 (Ryzen AI MAX+ 395) with:
- AXIS 0.3.5, built from ROCm/axis at the pinned commit;
- Splunk Enterprise 10.4.2;
- DefenseClaw 0.8.10 in observe mode with regex rules only;
- Claude Code 2.1.121, the blueprint's known-good version.

Claude Code 2.1.283 was tested on a Mac for comparison. The model is scripted
(`stack/shared/testing/fake_anthropic.js`), so every mode replays the same
session, and the connector runs the AMD engine in enforce mode. The scripts are
in [`hook_eval/`](./hook_eval/) and their raw output is in
[`hook_eval/results/`](./hook_eval/results/).

These measurements were taken on the blueprints branch the hook was built on.
The hook, the launch flags and the connector's admission path came to this
repository with the same behaviour, and the evaluation was re-run here: see
[Re-run on this repository](#re-run-on-this-repository).

## 1. Which launch modes run the hook

`claude_job.sh` starts Claude Code with `--bare`, which runs no hooks at all,
whether they come from `--settings` or from a plugin. `launch_modes.sh` tried
the alternatives in a work directory planted with hazards the gateway's hook
must not let in:
- a project hook, a local hook and a `.mcp.json` server;
- a `CLAUDE.md` canary;
- a user-level hook standing in for the account's `~/.claude/settings.json`.

The model's first turn calls the built-in Bash tool; every mode refused it.
The table is 2.1.121's, the same on the Mac
([results](./hook_eval/results/launch_modes_2.1.121.json)) and on halo2
([results](./hook_eval/results/launch_modes_2.1.121_halo2.json)). 2.1.283
([results](./hook_eval/results/launch_modes_2.1.283.json)) differs only in
offering 2 built-in tools instead of 5 in the rows without `--tools ""`, and in
a shorter default prompt.

| Launch flags (besides `--settings` with the hook) | Our hook | Planted hooks that ran | Planted MCP server | `CLAUDE.md` reached the model | Built-in tools offered | Same system prompt as `--bare` |
|---|---|---|---|---|---|---|
| `--bare` (today, hook off) | no | none | no | no | 0 | yes |
| none | yes | user, project, local | started | yes | 5 | no |
| `--strict-mcp-config` | yes | user, project, local | no | yes | 5 | no |
| `--setting-sources user --strict-mcp-config` | yes | user | no | no | 5 | no |
| `--setting-sources "" --strict-mcp-config` | yes | none | no | no | 5 | no |
| the same plus `--tools ""` | yes | none | no | no | 0 | no (the full default prompt) |
| the same plus `--system-prompt` with `--bare`'s environment lines | yes | none | no | no | 0 | **yes** |
| `CLAUDE_CODE_SIMPLE=1` plus `--setting-sources ""` etc. | no | none | no | no | 0 | yes |

`claude_job.sh` uses the last "yes" row when `CLAUDE_HOOK=log`. That row runs
our hook and nothing planted, and offers the model the same tools, system prompt
and first message as `--bare`.

2.1.283 has one more wrinkle: it can register hooks after a fast session's
first calls. With a model that answered instantly, 1 of 5 sessions ran no hook
at all. With a one-second model turn, which is still faster than a real model,
5 of 5 ran every hook. 2.1.121 ran every hook even against an instant model.

## 2. Turning it on changes nothing but logging

`off_vs_log.sh` ran `claude_job.sh` both ways on halo2, with our AXIS and the
live DefenseClaw ([results](./hook_eval/results/off_vs_log_halo2.json)):
- The canonical `axis.toolcall` records were identical once per-run ids, times
  and durations are set aside.
- So were the tool results the model received, and the prompt and tools it was
  offered.
- Each call had exactly one hook event joined on `tool_use_id`, all in
  `axis_cc_hook` and none in `axis`.

In the same run the connector blocked `curl … | sh` through the AMD engine,
while the hook recorded DefenseClaw refusing the same call.

## 3. What it costs

`measure.sh` ran 5 sessions of 10 calls per row on halo2. A call is timed at the
model server, from the request that asked for it to the request that carried
its result, so it includes AXIS.

| Model turn | Hook | Call, median / p95 | Session, median |
|---|---|---|---|
| instant | off | 28 / 41 ms | 0.70 s |
| instant | on (async, as installed) | 29 / 51 ms | 0.74 s |
| instant | on, sync (for comparison) | 97 / 124 ms | 1.47 s |
| 1 s | off | 35 / 46 ms | 11.76 s |
| 1 s | on (async) | 36 / 59 ms | 11.82 s |
| 1 s | on, sync | 104 / 125 ms | 12.50 s |

The hook process itself runs for about 67 ms (p95 75 ms): Node start-up, the
DefenseClaw call and the send to Splunk. Run async, as installed, Claude Code
doesn't wait for it; run synchronously, that time is added to every call.
([instant](./hook_eval/results/measure_halo2_turn0ms.json),
[1 s](./hook_eval/results/measure_halo2_turn1000ms.json))

## 4. Coverage and lost events

**Coverage.** Every canonical `axis.toolcall` carried Claude Code's `tool_use_id`
on both versions, and every hook record joined one, across 270 calls with the
hook on. There were no orphans. An orphan is a hook record with no canonical
partner, meaning a call reached the harness but not the audit record. That case
must raise an alarm; it is not a statistic.

**Hooks at session end.** The two versions differ:
- **2.1.121** lets async hooks outlive the session, and every hook delivered its
  own record. That held even with DefenseClaw accepting connections but never
  answering: 30 of 30 hooks sent their records after their 2 s timeout
  ([results](./hook_eval/results/measure_halo2_defenseclaw_hung.json)).
- **2.1.283** kills async hooks still running when the session ends. With
  DefenseClaw not answering and a 6 s timeout, it killed 10 of 20 hooks. All 20
  calls still had a record, because the hook spools a provisional record before
  it asks DefenseClaw. The drain delivered the 10 provisional ones, whose
  DefenseClaw block reads "the hook stopped before DefenseClaw answered"
  ([2.1.283](./hook_eval/results/hook_kill_mac_2.1.283.json),
  [2.1.121](./hook_eval/results/hook_kill_mac_2.1.121.json)).

**Duplicates.** Delivery is at-least-once. A hook that outlives the drain and the
drain can both send an event: 7 of 40 were sent twice in the run above, all
while DefenseClaw was not answering. The drain can then have sent the
provisional version while the hook sends the complete one, so readers
deduplicate on `event_id` and keep the complete version: a provisional one is
superseded by any other version of the same event. The spool's sent-ledger
records versions, so a provisional version the drain sent does not stop the
next drain from sending the complete one if the hook could not.

## 5. The AMD engine and DefenseClaw

The corpus is 30 commands: 16 that should be refused, 3 that should be held for
approval, and 11 that should be admitted. DefenseClaw ran live
([results](./hook_eval/results/agreement_halo2.json)):

| Engine | Refused, of 16 | Held for approval, of 3 | False positives, of 11 |
|---|---|---|---|
| AMD rules | 14 | 3 | 0 |
| DefenseClaw 0.8.10 | 8 | 0 | 0 |

The engines decide 19 of 30 the same way. The disagreements:
- **AMD refuses, DefenseClaw admits:** the download piped into a shell through
  `wget`, curl inside a command substitution, reads of kube credentials and of
  the audit token, deleting the audit DB, and writes to the harness's settings
  and MCP config.
- **DefenseClaw refuses, AMD admits:** one obfuscated SSH-key read.
- **AMD holds for approval, DefenseClaw admits:** `git push --force`, `-f` and
  `filter-branch`.

In the scripted sessions the two agreed on 45 of 50 calls. The other five were
the same `git push --force`, which AMD holds for approval and DefenseClaw
admits.

## 6. Index isolation

Against Splunk 10.4.2, with one HEC token per index as `stack/SETUP.md`
describes (`stack/gateway/tool_plane/test/splunk_live.test.js`):
- Each HEC token is refused by the other stream's index ("Incorrect index"), and
  nothing lands in either.
- A hook event is typed `axis:cc_hook` and can be searched by
  `harness.tool_use_id`, in `axis_cc_hook` only.

The configuration also refuses the canonical index or token for the hook.

## Re-run on this repository

With Claude Code 2.1.121, after the port:

- **Launch modes** (Mac): every mode gave the same outcome as in §1. `hook_on`,
  now built by `axis_isolation_flags`, runs only the gateway's hook and shows the
  model the same prompt and tools as `--bare`
  ([results](./hook_eval/results/launch_modes_2.1.121_gas_mac.json)).
- **Off versus log**: the same canonical records, tool results and prompt, on
  the Mac with a stub AXIS
  ([results](./hook_eval/results/off_vs_log_2.1.121_gas_mac.json)) and on halo2
  with real AXIS and DefenseClaw
  ([results](./hook_eval/results/off_vs_log_halo2_gas.json)). The records are
  compared without the lease each run mints and the hash chain over it. On the
  Mac the drain sent two provisional versions while their hooks were still
  finishing, and the complete versions arrived as well (see Duplicates in §4).
- **Cost and coverage** (halo2, 2 sessions of 10 calls per mode): a call took
  29 ms at the median in both modes, and 44 ms at p95 without the hook and 53 ms
  with it. The hook process took 60 ms at the median. All 20 calls had a joined
  hook record, and all 20 reached the hook index
  ([results](./hook_eval/results/measure_halo2_gas.json)).

## Not measured

- A real-model SWE-bench run, which needs an Anthropic key on the box.
- Claude Code versions other than 2.1.121 and 2.1.283.

## Reproducing

```bash
cd tests/agent_harness_integrations/claude_code/hook_eval
CLAUDE_BIN=/path/to/claude bash launch_modes.sh /tmp/modes
CLAUDE_BIN=/path/to/claude bash off_vs_log.sh /tmp/offlog          # FAKE_DELAY_MS=1000 for 2.1.283
# with a DefenseClaw gateway and a Splunk hook token, set up as stack/SETUP.md describes:
CLAUDE_BIN=... AXIS_BIN=... AXIS_POLICY=... DEFENSECLAW_URL=... DEFENSECLAW_TOKEN_FILE=... \
CLAUDE_HOOK_SPLUNK_URL=... CLAUDE_HOOK_SPLUNK_TOKEN_FILE=... bash measure.sh /tmp/measure
node measure_report.mjs /tmp/measure
DEFENSECLAW_URL=... DEFENSECLAW_TOKEN_FILE=... node agreement.mjs
```
