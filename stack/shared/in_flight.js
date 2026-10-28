// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Process-local in-flight AXIS/sandbox execs. M3 kill-on-expiry uses this.
// Completing does not kill. Scoped by lease_id / campaign_id (the work root).
// Not a grant. Not a second authority store.

const flights = new Set();

export function registerInFlight({ lease_id, campaign_id = null, kill } = {}) {
  if (!lease_id || typeof kill !== "function") return null;
  const rec = { lease_id, campaign_id: campaign_id || lease_id, kill };
  flights.add(rec);
  return rec;
}

export function unregisterInFlight(rec) {
  if (rec) flights.delete(rec);
}

/** Kill registered execs whose lease or campaign is in `leaseIds`. */
export function killInFlight(leaseIds) {
  const want = new Set((leaseIds || []).filter(Boolean));
  if (!want.size) return 0;
  let n = 0;
  for (const rec of [...flights]) {
    if (want.has(rec.lease_id) || want.has(rec.campaign_id)) {
      try {
        rec.kill();
      } catch {
        /* already gone */
      }
      flights.delete(rec);
      n += 1;
    }
  }
  return n;
}

export function resetInFlight() {
  flights.clear();
}

export function inFlightCount() {
  return flights.size;
}

/**
 * Persist EXPIRED for due rows, then kill matching in-flight execs.
 * Interval is unref'd so tests can exit. getAuth may return null after close.
 */
export function startExpiryWatcher(getAuth, { intervalMs = 1000, kill = killInFlight } = {}) {
  const timer = setInterval(() => {
    try {
      const auth = typeof getAuth === "function" ? getAuth() : getAuth;
      if (!auth || typeof auth.expireDueAll !== "function") return;
      const ids = auth.expireDueAll();
      if (ids?.length) kill(ids);
    } catch {
      /* sink closed */
    }
  }, intervalMs);
  if (typeof timer.unref === "function") timer.unref();
  return () => clearInterval(timer);
}
