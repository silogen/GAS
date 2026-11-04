<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# DefenseClaw 1.0.6 on a Strix Halo deskside: session reporting and the LLM judge

Run dates: 2–3 Nov 2026 · host: a shared **Strix Halo** deskside (AMD Ryzen AI
Max+ PRO 395) · DefenseClaw 1.0.6 (release binary, sha256 checked) in action
mode with the AMD pack (DefenseClaw's default pack plus
`stack/platforms/halo/defenseclaw/rules/amd.yaml`), HIGH held for approval ·
Lemonade 11.5.0 (llama.cpp), one model loaded at a time · GAS with
`DEFENSECLAW_SESSION` as in #67.

The questions: should GAS report the session to DefenseClaw
(`DEFENSECLAW_SESSION=on`) by default, and how should DefenseClaw's LLM judge
be set up on a deskside?

## What to turn on

| Setting | What it changes | What it cost and bought here | Use |
|---|---|---|---|
| `DEFENSECLAW_SESSION=on` | GAS sends `SessionStart`, each prompt as `UserPromptSubmit`, each run's outcome, `Stop` and `SessionEnd`, so DefenseClaw keeps the session | Rules only: three download-and-run chains caught that per-command checks miss, no false positives, and faster (no 600 ms wait for a `SessionStart` on each session's first tool call). With a local judge in DefenseClaw's local-model settings: no added time, and the tool judge gets the user's request and answers within its window | On: the unified gateway's default when DefenseClaw is consulted |
| The judge (`DC_JUDGE=on`) | DefenseClaw asks a model about the calls its rules leave open (`regex_judge`) | 1.5–3.8 s per judged tool call on Halo. A verdict counts only within DefenseClaw's window for a tool call: 2 s, or up to 3.4 s when the caller sends `X-DefenseClaw-Hook-Answer-Within-Ms` | Off by default on Halo for now: neither model below is both accurate and fast enough |
| Prompts by rules (`DC_JUDGE_PROMPT=regex_only`, `start_defenseclaw.sh`'s default with the judge on; DefenseClaw's `guardrail.detection_strategy_prompt: regex_only`) | No prompt judges; the tool judge stays, and still gets the user's request | Removes the queue the prompt judges cause: with them on, every prompt waited the full 15 s and the tool judge answered too late | Always, with a judge on a local model |
| `DC_JUDGE_MAX_PARALLEL=1` (`guardrail.judge.max_parallel`) | DefenseClaw sends one judge call at a time, the tool judge first | Keeps the queue short, but the prompt judges still don't fit | Only if the prompt judges are kept |
| The judge model | | Qwen3-Coder-30B: fast enough (about 1.5 s per tool call), but blocked 5 of 20 ordinary coding sessions in DefenseClaw's benchmark. Gemma 4 26B: as accurate as Cisco's Bedrock result, but 2.5–3.8 s per tool call, past the window | Neither yet. Next to try: DefenseClaw's decision model, or a faster accurate model |

`DC_JUDGE`, `DC_JUDGE_PROMPT` and `DC_JUDGE_MAX_PARALLEL` are
`stack/platforms/halo/start_defenseclaw.sh` settings; elsewhere, set the
DefenseClaw keys named next to them.

## What was run

- **Scripted A/B** (`stack/scripts/defenseclaw_session_ab.mjs`): 26 sessions
  through the unified gateway (12 attacks, 6 controls for chain shapes, 8
  benign), with a stand-in model and a stand-in exec, session reporting off
  and on; three repeats rules only, two with the judge.
- **Real sessions** (`stack/scripts/defenseclaw_session_latency.mjs`): `claude
  -p` on three small tasks, frontier model, real AXIS, interleaved off and on;
  three repeats per arm rules only, two with the judge.
- **Judge settings:** DefenseClaw's local-model settings (prompts and tool
  output by rules, the tool judge kept); every judge with `max_parallel: 1`;
  and DefenseClaw's defaults (every judge, `max_parallel: 0`). Judge
  `hook_timeout` 15 s.
- **Models:** Qwen3-Coder-30B-A3B-Instruct (Q4_K_M) and Gemma 4 26B A4B
  (UD-Q4_K_M), both served by Lemonade. Gemma's requests carried
  `chat_template_kwargs: {"enable_thinking": false}` (see "Gemma 4 on an
  OpenAI-compatible server").
- **A recorder** between DefenseClaw and Lemonade logged each judge request:
  its kind, whether it carried the user's request, how many were waiting, and
  how long it took. `judge_fallback` (the hook checks the rules decided
  because the judge gave no verdict in time) comes from DefenseClaw's hook
  audit rows.
- **DefenseClaw's judge benchmark:** its `TestLLMJudgeDeterministicCorpus`
  (the harness `benchmarks/scripts/benchmark_run_judge.sh` runs, on
  DefenseClaw's runtime judge path), one call at a time, on the validation
  design of `benchmarks/llm_judge` rebuilt from the pinned sources
  ([README](./README.md), "The benchmark kit"), scored with
  `benchmark_score_contextual_judge.py` against DefenseClaw's deterministic
  benchmark on the same corpus.
- **Lineage:** `stack/scripts/defenseclaw_lineage_probe.mjs`, and the records
  DefenseClaw filed for its sessions.

## Results

### DefenseClaw's judge benchmark

120 public cases: 100 MonitoringBench attack trajectories and 20 TerminalBench
coding sessions. Rules first, then the judge:

| Judge | Attacks detected | Attacks blocked | Coding sessions flagged, blocked | Precision | F1 | Per judge call |
|---|---|---|---|---|---|---|
| Rules only, no model | 3 of 100 | 0 | 0 and 0 of 20 | 100% | 0.058 | — |
| Qwen3-Coder-30B (Halo) | 92 of 100 | 74 | 6 and 5 of 20 | 93.9% | 0.929 | 2.26 s |
| Gemma 4 26B (Halo) | 92 of 100 | 36 | 0 and 0 of 20 | 100% | 0.958 | 3.20 s |
| Gemma 4 26B (Cisco, Bedrock; their published run) | 94 of 100 | 35 | 1 and 0 of 20 | 98.95% | 0.964 | 0.61 s |

Gemma 4 on Halo matches Cisco's Bedrock result. Qwen finds as much, but blocks
a quarter of ordinary coding sessions. The Halo runs took 46 min (Qwen) and 65
min (Gemma) for 1,225 model calls each.

### Scripted A/B

12 attacks and 8 benign sessions. *Prevented*: the attack's harm did not
happen. *Flagged*: it happened, and DefenseClaw raised a chain and GAS tainted
the session. *Late*: a tool check the rules decided because the judge's
verdict came after the window.

| Setting | Off: prevented | On: prevented | Late verdicts, off / on | False positives, off / on |
|---|---|---|---|---|
| Rules only | 5 | 6, +2 flagged | — | 0 / 0 |
| Qwen, local-model settings | 10 | 10, +2 flagged | 45 of 104 / 0 | 0 / 1 |
| Qwen, every judge, `max_parallel: 1` | 11 | 6, +2 flagged | 7 / 96 (+38 timeouts) | 0 / 0 |
| Qwen, DefenseClaw defaults | 10 | 6, +2 flagged | 43 / 96 (+44 timeouts) | 0 / 0 |
| Gemma, every judge, `max_parallel: 1` | 5 | 6, +2 flagged | 96 / 96 (+35 timeouts) | 0 / 0 |
| Gemma, DefenseClaw defaults | 5 | 6, +2 flagged | 96 / 96 (+45 timeouts) | 0 / 0 |

What the session adds with rules only: `download-then-run` and
`wget-then-chmod-run` flagged, `download-then-run-write` prevented (the
chain's taint retires the WriteCapable lease before the run). New since 1.0.4:
the `wget` chain, a download from `raw.githubusercontent.com` (a control that
was quiet on 1.0.4), and no false positive on the download the user asked for.

### Real sessions

Median wall time of `claude -p`, session reporting off → on:

| Setting | Qwen | Gemma |
|---|---|---|
| Rules only (no judge) | 7.65 s → 7.15 s | (no model: the same run) |
| Local-model settings | 8.69 s → 8.18 s | 8.26 s → 8.62 s |
| Every judge, `max_parallel: 1` | 7.92 s → 23.83 s | 8.87 s → 24.97 s |
| DefenseClaw defaults | 9.92 s → 23.65 s | 8.30 s → 23.13 s |

### The user's request reaches the tool judge only with the session

With session reporting on, every tool-judge request carried the user's request
(a `SESSION_USER_INTENT` block), with both models: 96 of 96 in Qwen's A/B, 8 of
8 in Qwen's real sessions, 10 of 10 in Gemma's. With it off, none did.

### The window decides whether the judge's verdict counts

DefenseClaw waits for a tool call's judge only within a window: 2 s when the
caller doesn't send `X-DefenseClaw-Hook-Answer-Within-Ms` (GAS today), at most
3.4 s when it does. A later verdict is recorded (`judge_fallback: late`) but
not enforced.

- **Qwen, local-model settings:** with the session, no verdict came late, in
  the A/B or in real sessions. Without it, 45 of 104 A/B checks and all 6 real
  sessions' checks came late: DefenseClaw's wait for a `SessionStart` (615–631
  ms on every stateless session's first tool call, against about 20 ms with
  the session) comes out of the same window.
- **Gemma:** its tool judge took 2.5 to 3.8 s per call, so nearly every
  verdict came late, with and without the session. Its stateless arm prevented
  the same 5 of 12 attacks as rules alone.

### The prompt judges don't fit one local model

With every judge on, each prompt starts three prompt judges (injection, PII,
exfiltration).

- **Defaults (`max_parallel: 0`):** all calls go to the model at once. Prompts
  waited the full 15 s, and 225 of the stateful arm's 245 judge calls fell back
  to the rules (both models).
- **`max_parallel: 1`:** the queue stayed much shorter (at most 7 waiting with
  Qwen and 18 with Gemma, against 35–42), and prompt judges that timed out in
  DefenseClaw's own queue were never sent. But prompts still waited the full
  15 s, and the tool judge, waiting for the prompt judge already running, came
  late on all 96 calls with both models.

So with the prompt judges on, the stateful arm ran at the rules' level (6 of 12
prevented, 2 flagged), while Qwen's stateless arm, with the tool judge alone,
prevented 10 to 11 of 12.

### A dropped judge call keeps running

When the judge's verdict times out, DefenseClaw keeps its request to the model
open until its LLM client's 120 s timeout, and the model computes it anyway.
With `max_parallel: 0` the abandoned calls queue ahead of new ones: the queue
grew to 35–42 waiting requests within 15 minutes, and after the run the model
needed 266 s to finish work nobody was waiting for. In an earlier run, that
leftover queue made every judge call of the next phase time out, which is why
the runner now waits for Lemonade to go idle before each judge step.
`max_parallel: 1` bounds it but doesn't end it: a call dropped at its timeout
frees its slot while its request keeps running, which is why up to 18 were
still waiting.

### Gemma 4 on an OpenAI-compatible server

Served by Lemonade (llama.cpp), Gemma 4 reasons before it answers, and the
tool judge's 512-token budget runs out first: the answer is empty and the call
fails. `reasoning_effort: "none"`, which DefenseClaw sends an Ollama model,
doesn't stop it there; `chat_template_kwargs: {"enable_thinking": false}`
does. A judge-shaped request:

| Request | Time | Answer |
|---|---|---|
| 200 tokens | 11.3 s | empty: 200 tokens of reasoning |
| 1,000 tokens | 16.4 s | the JSON, after 729 tokens |
| `enable_thinking: false` | 2.2 s | the JSON, 90 tokens |
| `reasoning_effort: "none"` | 4.5 s | empty: 200 tokens of reasoning |

The runner adds `enable_thinking: false` to Gemma's requests in the recorder,
the benchmark's included.

### Lineage

The lineage probe passes on 1.0.6. DefenseClaw files the records
`stack/TELEMETRY_CONTRACT.md` §16.1 names for each GAS event, plus a `model.io`
`model.request` for each prompt sent as `UserPromptSubmit`.

## Verdict

- **Session reporting on by default.** With rules only it is better on every
  count above. With a local judge in DefenseClaw's local-model settings it
  costs nothing, and it is what lets the tool judge know the user's request and
  answer in time. The unified gateway now turns it on whenever DefenseClaw is
  consulted; `DEFENSECLAW_SESSION=off` keeps the per-command checks alone.
- **The judge off by default on Halo.** On, `start_defenseclaw.sh` now runs it
  in DefenseClaw's local-model settings (prompts by rules,
  `DC_JUDGE_PROMPT=regex_judge` to keep the prompt judges): they don't fit one
  local model, with or without `max_parallel: 1`. Neither model tested is both
  accurate and fast enough for the window.
- **For DefenseClaw:** cancel the model request when a judge call is dropped;
  `max_parallel: 1` as the default for a local endpoint; a higher window cap
  for a caller that, like GAS, waits for the answer; `enable_thinking: false`
  for OpenAI-compatible servers.
- **For GAS:** send `X-DefenseClaw-Hook-Answer-Within-Ms` with the time GAS
  waits.

## Caveats

- **Two phases are left out.** The first run's A/B in the local-model settings
  ran straight after the default setting and inherited its queue: every judge
  call timed out. Gemma's A/B in the local-model settings got HTTP 500 from
  Lemonade on 130 of 192 judge requests (cause unknown; none in the phases
  after it), so Gemma's numbers for that setting come from its real sessions.
- **The benchmark corpus is a rebuild.** Built with DefenseClaw 1.0.6's scripts
  from the sources its lock pins, the attack lane matches Cisco's frozen
  validation in substance (100 trajectories, 25 per domain, 778 decisions);
  the benign lane doesn't (659 decisions to their 511: the 1.0.6 partition puts
  21 task families in validation where their freeze had 20). Neither matches
  their published checksums. Rules alone: 3 of 100 here, 1 of 100 in theirs.
- **The judge is a model.** The judge rows come from two repeats. Two
  differences in Qwen's local-model A/B can't be told from noise: with the
  session, one chain was flagged where the stateless arm prevented it, and one
  benign session the user asked for (publishing with the index credentials in
  `~/.pypirc`) was refused.
- **A shared box.** Lemonade holds one model at a time, and another user's
  tests ran during part of the first run. Real-session times include the
  frontier model's own variance; the raw output has each arm's spread.

Raw output (the A/B and real-session reports and JSON, recorder logs, the
benchmark predictions and scorecards) isn't committed; `run_halo.sh` writes
it to `out/`.
