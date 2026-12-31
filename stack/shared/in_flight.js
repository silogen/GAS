// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Process-local in-flight AXIS/sandbox execs, killed when their lease expires
// or is stopped (startStopWatcher, an approver's stop, a withdrawal of its
// catalog row). Completing, or ending
// as work ends, does not kill. Scoped by lease_id / campaign_id (the work root).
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
 * Each tick: persist EXPIRED for due rows where this process holds the ledger
 * (expireDueAll), then kill the in-flight execs whose lease, or a lease above
 * it, expired, was stopped or had its catalog row withdrawn (stoppedAmong,
 * which the broker answers when it holds the ledger). A lease that ended as work ends is not stopped: its exec
 * finishes, and its next effect is refused. Interval is unref'd so tests can
 * exit. getAuth may return null after close.
 */
export function startStopWatcher(getAuth, { intervalMs = 1000, kill = killInFlight } = {}) {
  const timer = setInterval(() => {
    try {
      const auth = typeof getAuth === "function" ? getAuth() : getAuth;
      if (!auth) return;
      if (typeof auth.expireDueAll === "function") {
        const ids = auth.expireDueAll();
        if (ids?.length) kill(ids);
      }
      if (!flights.size || typeof auth.stoppedAmong !== "function") return;
      const stopped = auth.stoppedAmong([...new Set([...flights].map((rec) => rec.lease_id))]);
      if (stopped?.length) kill(stopped);
    } catch {
      /* sink closed */
    }
  }, intervalMs);
  if (typeof timer.unref === "function") timer.unref();
  return () => clearInterval(timer);
}
