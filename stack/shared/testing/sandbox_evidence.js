// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Wire evidence for the existing per-call helper fixtures. The socket tests
// in the client and gateway exercise the other modes and refusal paths.
import { digestText } from "../policy_digest.js";

export const perCallPin = Object.freeze({
  axis_mode: "per_call", helper_axis_mode: "per_call", runner_axis_mode: "per_call",
});

export function perCallEvidence(leaseId, policy, enforcing = true) {
  return {
    degraded: [],
    execution: {
      lease_id: leaseId, axis_mode: "per_call", policy_digest: digestText(policy),
      axis_invoked: true, axis_enforced: enforcing, axis_starts: 1,
    },
  };
}
