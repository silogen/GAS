# GPU telemetry A/B — amd-halo (20261005T082943Z)

5 calls per arm, 400 max tokens, 1000 ms sampling, 20 s idle windows.

| arm | phase | s | samples | busy avg % | busy max % | power avg W | power max W | temp max °C | sclk avg MHz | energy J |
|---|---|---|---|---|---|---|---|---|---|---|
| local | idle_pre | 20 | 19 | 0 | 0 | 5.9 | 7.08 | 30 | 600 | 112 |
| local | load | 31.2 | 32 | 93.4 | 99 | 80.24 | 87.09 | 54 | 2770 | 2568 |
| local | idle_post | 20 | 20 | 3.6 | 46 | 10.49 | 45.07 | 41 | 684 | 210 |
| frontier | idle_pre | 20 | 20 | 0 | 0 | 6.01 | 7.09 | 37 | 600 | 120 |
| frontier | load | 31.6 | 31 | 0 | 0 | 7.02 | 10.08 | 35 | 600 | 218 |
| frontier | idle_post | 20 | 20 | 0 | 0 | 7.98 | 10.01 | 33 | 600 | 160 |

| arm | calls | statuses | tier | model | in tok | out tok | avg call ms | calls with gpu block | Σ llm.request.gpu J | load excess J | excess J / out tok |
|---|---|---|---|---|---|---|---|---|---|---|---|
| local | 5 | 200 200 200 200 200 | local | Qwen3-Coder-30B-A3B-Instruct-Q4_K_M | 155 | 2000 | 6237 | 5 | 2383 | 2384 | 1.192 |
| frontier | 5 | 200 200 200 200 200 | frontier | claude-sonnet-4.6 | 160 | 2000 | 6318 | 0 | 0 | 28 | 0.014 |
