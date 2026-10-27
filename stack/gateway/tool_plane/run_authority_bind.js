// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Bind a catalog child for one run call, then restore the process holder.
// Mismatch is recorded before bind. Never throws out of resolve.

import { resolveRunAuthority } from "../../shared/run_authority.js";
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
