<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# gpu_telemetry — local Lemonade vs frontier, as seen by device telemetry

What does the gateway's device telemetry (GPU, NPU, CPU) record when the same prompts are served
locally on the Strix Halo iGPU versus by a frontier model in the cloud? Both
telemetry paths in [`../../stack/`](../../stack/) are exercised in one run:

- **`device_samples`** — continuous samples, every `DEVICE_SAMPLE_INTERVAL_MS`, whether
  or not a request is in flight (`TELEMETRY_CONTRACT.md` §9.3).
- **`llm.request.gpu`** — the per-call block on each local `llm.request`,
  sampled at the start and end of the call (§9.2).

## Method

Two arms, run one after the other through the unified gateway, each with its own
`AUDIT_DB`:

| Arm | Gateway config | Serves |
|-----|----------------|--------|
| `local` | `LEMON_TRANSLATE_LOCAL=1`, `LEMON_UPSTREAM` = local Lemonade | Lemonade on the iGPU |
| `frontier` | `LEMON_FORCE_FRONTIER=1`, `FRONTIER_*` from the environment or `GW_ENV` | Anthropic-compatible frontier |

Each arm is `idle_pre` → `load` (N identical Anthropic `/v1/messages` calls,
back to back) → `idle_post`. The idle windows give the device baseline in the
same run. Excess energy for an arm is its load energy minus `idle_pre` mean
power × load duration.

## Run

On the Halo box, with the stack's `node_modules` in place:

```bash
cd experiments/gpu_telemetry
GW_ENV=$HOME/gw_env.sh bash run.sh                 # both arms
bash run.sh                                        # local arm only
N=10 IDLE_S=30 INTERVAL_MS=500 GW_ENV=... bash run.sh
node analyze.mjs out-<utc>                         # re-analyze a run
```

The frontier arm needs `ANTHROPIC_BASE_URL` and `ANTHROPIC_CUSTOM_HEADERS`
(`<header>: <key>`), exported directly or from the `GW_ENV` file. Set
`LEMON_MODEL` to the model Lemonade already has loaded; a different name makes
Lemonade load that model. Other knobs: `N`, `IDLE_S`, `MAX_TOKENS`, `INTERVAL_MS`,
`LEMON_UPSTREAM`, `LEMON_MODEL`, `FRONTIER_MODEL`, `PROMPT`, `PORT`, `OUT`; see
the header of `run.sh`. The script only sends requests to Lemonade; it never
restarts it or changes its model.

## Files

- `run.sh` — runs both arms and records phase boundaries.
- `analyze.mjs` — writes `summary.md`, `summary.json`, `timeline.csv`, `timeline.svg`.
- `results/<utc>/` — committed runs: `summary.md` and `timeline.png`.
- [`RESULTS.md`](./RESULTS.md) — measured runs and findings.

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
