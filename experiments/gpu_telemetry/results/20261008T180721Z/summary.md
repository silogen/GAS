<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Device telemetry A/B — AMD RYZEN AI MAX+ 395 w/ Radeon 8060S (20261008T180721Z)

5 calls per arm, 400 max tokens, 1000 ms sampling, 20 s idle windows.

| arm | phase | s | samples | gpu busy avg % | gpu busy max % | package power avg W | package power max W | gpu temp max °C | sclk avg MHz | energy J | cpu busy avg % | cpu power avg W | cpu temp max °C |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| local | idle_pre | 20 | 20 | 0 | 0 | 5.31 | 7.09 | 30 | 600 | 106 | 0.1 | 0.1 | 31 |
| local | load | 50.8 | 50 | 97.8 | 100 | 93.29 | 100.01 | 59 | 2866 | 4664 | 7.8 | 17.38 | 75.1 |
| local | idle_post | 20 | 20 | 6.6 | 83 | 12.05 | 83.05 | 50 | 752 | 241 | 0.4 | 1.34 | 73.4 |
| frontier | idle_pre | 20 | 20 | 0 | 0 | 5.4 | 6.09 | 40 | 600 | 108 | 0 | 0.09 | 41.1 |
| frontier | load | 33 | 32 | 0 | 0 | 6.02 | 7.07 | 38 | 600 | 193 | 0.2 | 0.2 | 38.1 |
| frontier | idle_post | 19.4 | 20 | 0 | 0 | 5.4 | 7.01 | 34 | 601 | 108 | 0 | 0.07 | 34.9 |

| arm | calls | statuses | tier | model | in tok | out tok | avg call ms | calls with gpu block | Σ llm.request.gpu J | load excess J | excess J / out tok |
|---|---|---|---|---|---|---|---|---|---|---|---|
| local | 5 | 200 200 200 200 200 | local | Qwen3-8B-GGUF | 155 | 2000 | 10159 | 5 | 4346 | 4394 | 2.197 |
| frontier | 5 | 200 200 200 200 200 | frontier | claude-sonnet-4.6 | 160 | 2000 | 6593 | 0 | 0 | 15 | 0.008 |
