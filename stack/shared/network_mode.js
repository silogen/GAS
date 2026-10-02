// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Egress claim → AXIS network class. Envelope stays local power.
// AXIS YAML on Halo is still `network: block` until the runtime can pin
// a gateway-only allowlist. This module records the intended mode on the
// receipt so the egress hop and a later policy file share one decision.

export const NETWORK_MODE = {
  block: "block",
  gatewayOnly: "gateway-only",
};

export function networkModeForEgress(egress) {
  return Array.isArray(egress) && egress.length > 0
    ? NETWORK_MODE.gatewayOnly
    : NETWORK_MODE.block;
}
