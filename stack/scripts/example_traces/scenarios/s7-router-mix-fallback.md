<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# s7 — router mix and fallback

The unified gateway runs with `LEMON_ROUTER=on`, backed by the vLLM Semantic Router classifying the last user message. A scripted agent sends the same two prompts in two sessions.

- `example-router-mix` (frontier key present):
  - "What is the capital of France?" gives `routing.decision=local-simple` and `tier=local`, served by the Lemonade model.
  - "Prove that sqrt 2 is irrational…" gives `routing.decision=frontier-reasoning` and `tier=frontier`. `selected_model` is the router's pick; `request.model` is the frontier model that served it (`FRONTIER_MODEL`).
- `example-router-nokey` (no frontier key): the same hard prompt is still classified `frontier-reasoning`, but it is served locally and recorded as `tier=local`. The router's decision and the actual tier are both kept.

The mix session is only present when a frontier key was set.
