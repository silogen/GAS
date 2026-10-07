<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# GPU telemetry A/B — results

**Run:** 2026-10-05 08:29 UTC, `results/20261005T082943Z/`

| | |
|---|---|
| Host | `amd-halo`, AMD Ryzen AI MAX+ 395 w/ Radeon 8060S (Strix Halo) |
| Local model | `Qwen3-Coder-30B-A3B-Instruct-Q4_K_M` on Lemonade 11.5 (llama.cpp, iGPU), already loaded |
| Frontier model | `claude-sonnet-4.6` via an Anthropic-compatible gateway |
| Calls | 5 per arm, same prompt, `max_tokens=400` (every call hit the limit) |
| Sampling | `GPU_SAMPLE_INTERVAL_MS=1000`, 20 s idle before and after each arm |

![gpu_samples timeline](./results/20261005T082943Z/timeline.png)

## Device (`gpu_samples`)

| Arm | Phase | Seconds | Busy avg % | Busy max % | Power avg W | Power max W | Temp max °C | Sclk avg MHz | Energy J |
|---|---|---|---|---|---|---|---|---|---|
| local | idle_pre | 20 | 0 | 0 | 5.9 | 7.1 | 30 | 600 | 112 |
| local | load | 31.2 | 93.4 | 99 | 80.2 | 87.1 | 54 | 2770 | 2568 |
| local | idle_post | 20 | 3.6 | 46 | 10.5 | 45.1 | 41 | 684 | 210 |
| frontier | idle_pre | 20 | 0 | 0 | 6.0 | 7.1 | 37 | 600 | 120 |
| frontier | load | 31.6 | 0 | 0 | 7.0 | 10.1 | 35 | 600 | 218 |
| frontier | idle_post | 20 | 0 | 0 | 8.0 | 10.0 | 33 | 600 | 160 |

## Calls (`llm.request`)

| Arm | Calls | Status | Tier | In tok | Out tok | Avg call ms | With `gpu` block | Σ `gpu.energy_joules` | Excess J | Excess J / out tok |
|---|---|---|---|---|---|---|---|---|---|---|
| local | 5 | 5 × 200 | local | 155 | 2000 | 6237 | 5 | 2383 | 2384 | 1.19 |
| frontier | 5 | 5 × 200 | frontier | 160 | 2000 | 6318 | 0 | 0 | 28 | 0.01 |
## Findings

1. **Local inference is visible on the device; frontier is not.** During the
   local calls the iGPU ran at 93 % average (99 % peak), package power rose from
   about 6 W to 80 W and sclk from 600 to 2770 MHz. During the frontier calls the
   GPU stayed at 0 % and sclk at 600 MHz.
2. **Local costs about 1.2 J per output token on the device.** 2384 J above the
   idle baseline for 2000 output tokens. The frontier arm adds 28 J, which is not
   GPU work (busy stayed 0 %): `power_w` is the whole-APU package power, so it
   also counts the CPU sending requests and waiting on TLS.
3. **Continuous samples also show the ramp-down.** The GPU settles 2–4 s after
   the last call returns (`idle_post` peaks at 46 % / 45 W), outside any call;
   `gpu_samples` records it.
4. **Each arm writes only its own records.** Every local `llm.request` carries a
   `gpu` block and `routing.tier=local`; every frontier `llm.request` has
   `gpu=null` and `routing.decision=forced-frontier`. `gpu_samples` rows never
   enter `events`: each arm's `events` holds exactly 7 rows (session start,
   5 × `llm.request`, session end).
5. **Latency was the same in this setup.** About 6.2 s per 400-token call on both
   arms, so the difference here is where the energy is spent, not wall time.

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
