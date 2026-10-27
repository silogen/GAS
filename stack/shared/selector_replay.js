// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Replay scores are only valid for the prompt they were captured against.
// Fixtures that omit `state` stay usable in unit tests.

export function assertReplayMatchesPrompt(jev, state) {
  const recorded = String(jev?.state || "").trim();
  if (!recorded) return;
  const got = String(state || "").trim();
  if (recorded !== got) {
    throw new Error("AXIS_JEV_REPLAY state does not match prompt");
  }
}
