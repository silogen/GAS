// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Routing a tool call that names no row (fetch, search, pull request): of the
// leases of the turn that can complete it, the least privileged by the order
// compareGrants defines (shared/catalog.js). Leases that grant the same go to
// the turn's own lease, else the first in catalog order. When no lease is
// below all the others, the call is not routed: the agent names a row.

import { compareGrants } from "./catalog.js";

/**
 * @param {Array<{ grant: object, turn?: boolean }>} fitting the leases that
 *   can complete the call, in catalog order, each with its row's grant
 *   ({ envelope, project, egress, axis }).
 * @returns {{ pick: object } | { refused: "name_a_row", labels: string[] } | null}
 *   null when no lease fits.
 */
export function leastPrivileged(fitting, compare = compareGrants) {
  if (!fitting.length) return null;
  const least = fitting.filter((a) => fitting.every((b) => a === b || [-1, 0].includes(compare(a.grant, b.grant))));
  if (!least.length) return { refused: "name_a_row", labels: fitting.map((f) => f.label).filter(Boolean) };
  return { pick: least.find((c) => c.turn) ?? least[0] };
}
