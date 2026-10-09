<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Device telemetry A/B — results

**Run:** 2026-10-08 18:07 UTC, `results/20261008T180721Z/`

| | |
|---|---|
| Device | AMD Ryzen AI MAX+ 395 w/ Radeon 8060S (Strix Halo) |
| Local model | `Qwen3-8B-GGUF` (Q4_1, dense) on Lemonade 11.5 (llama.cpp, iGPU), already loaded |
| Frontier model | `claude-sonnet-4.6` via an Anthropic-compatible gateway |
| Calls | 5 per arm, same prompt, `max_tokens=400` (every call hit the limit) |
| Sampling | `DEVICE_SAMPLE_INTERVAL_MS=1000`, 20 s idle before and after each arm |

![device_samples timeline](./results/20261008T180721Z/timeline.png)

## Device (`device_samples`)

Package power is `gpu_power_w`, the whole-APU package; CPU power is part of it.

| Arm | Phase | Seconds | GPU busy avg % | GPU busy max % | Package W avg | Package W max | GPU temp max °C | Sclk avg MHz | Energy J | CPU busy avg % | CPU W avg | CPU temp max °C |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| local | idle_pre | 20 | 0 | 0 | 5.3 | 7.1 | 30 | 600 | 106 | 0.1 | 0.1 | 31 |
| local | load | 50.8 | 97.8 | 100 | 93.3 | 100.0 | 59 | 2866 | 4664 | 7.8 | 17.4 | 75.1 |
| local | idle_post | 20 | 6.6 | 83 | 12.1 | 83.1 | 50 | 752 | 241 | 0.4 | 1.3 | 73.4 |
| frontier | idle_pre | 20 | 0 | 0 | 5.4 | 6.1 | 40 | 600 | 108 | 0 | 0.1 | 41.1 |
| frontier | load | 33 | 0 | 0 | 6.0 | 7.1 | 38 | 600 | 193 | 0.2 | 0.2 | 38.1 |
| frontier | idle_post | 19.4 | 0 | 0 | 5.4 | 7.0 | 34 | 601 | 108 | 0 | 0.1 | 34.9 |

## Calls (`llm.request`)

| Arm | Calls | Status | Tier | In tok | Out tok | Avg call ms | With `gpu` block | Σ `gpu.energy_joules` | Excess J | Excess J / out tok |
|---|---|---|---|---|---|---|---|---|---|---|
| local | 5 | 5 × 200 | local | 155 | 2000 | 10159 | 5 | 4346 | 4394 | 2.20 |
| frontier | 5 | 5 × 200 | frontier | 160 | 2000 | 6593 | 0 | 0 | 15 | 0.01 |

"Excess" is load-phase energy minus the arm's idle_pre power × load seconds.

## Findings

1. **Local inference is visible on the device; frontier is not.** During the
   local calls the iGPU ran at 98 % average, package power rose from about 5 W
   to 93 W and sclk from 600 to 2866 MHz. During the frontier calls the GPU
   stayed at 0 % and package power at 6 W.
2. **Local costs about 2.2 J per output token on the device.** 4394 J above the
   idle baseline for 2000 output tokens. The two measurements agree: the
   per-call `llm.request.gpu` blocks sum to 4346 J. The frontier arm adds 15 J.
3. **The CPU is part of local inference too.** CPU busy rose to 8 % (about 2.5
   of 32 threads) and CPU power to 17 W of the 93 W package, with the CPU
   reaching 75 °C. On the frontier arm the CPU stayed at 0.2 %.
4. **Continuous samples show the ramp-down.** The GPU settles a few seconds
   after the last call returns (`idle_post` peaks at 83 % / 83 W), outside any
   call; only `device_samples` records it.
5. **Local was slower with this model.** 10.2 s per 400-token call locally
   versus 6.6 s on the frontier.

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
