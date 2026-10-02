// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Egress claim → AXIS network class. Envelope stays local power.
// Empty egress → block YAML. Any audience → sibling *-gateway.yaml pinned
// to this gateway's loopback (not github.com, not network: allow).

export const NETWORK_MODE = {
  block: "block",
  gatewayOnly: "gateway-only",
};

export function networkModeForEgress(egress) {
  return Array.isArray(egress) && egress.length > 0
    ? NETWORK_MODE.gatewayOnly
    : NETWORK_MODE.block;
}
