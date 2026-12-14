// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Bind a catalog child for one run call, then restore the process holder.
// Mismatch is recorded before bind. Never throws out of resolve.

import { resolveRunAuthority, routeOfResolved } from "../../shared/run_authority.js";
import { buildAuthorityMismatch } from "./sqlite_events.js";

function leaseGetOf(sink) {
  return (id) => {
    try {
      return sink?.leases?.()?.get?.(id) ?? null;
    } catch {
      return null;
    }
  };
}

export async function withCatalogBind(
  { identity, sink, catalog, catalogAdmit, claimedRaw, seq, fallbackLease = null },
  fn,
) {
  const resolved = resolveRunAuthority({
    claimedRaw,
    catalog,
    catalogAdmit,
    leaseGet: leaseGetOf(sink),
    fallbackLease,
  });
  if (resolved.mismatch && typeof sink?.emit === "function") {
    sink.emit(buildAuthorityMismatch(identity, { seq, ...resolved.mismatch }));
  }
  // The call's axis.toolcall records how it came to its lease. `identity` is
  // this call's own (identity.forCall), and a command left running records
  // after this returns, so it is not restored.
  identity.route = routeOfResolved(resolved);
  if (!resolved.bind || !resolved.lease?.lease_id) {
    return fn({ resolved, bound: false });
  }
  const snap = identity.snapshotLineage();
  try {
    identity.bindLease(resolved.lease);
    return await fn({ resolved, bound: true });
  } finally {
    identity.restoreLineage(snap);
  }
}
