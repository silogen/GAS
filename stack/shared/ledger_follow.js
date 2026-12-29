// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Runs a shipper as the ledger is written instead of on a timer: once at the
// start, then each time the ledger or its write-ahead log changes, after the
// writes settle (`settleMs`). The directory is watched, not the files:
// SQLite replaces and truncates the -wal and -journal files, which a watch on
// the file itself does not survive. `idleMs` runs it anyway when nothing was
// seen for that long, for a change a watch missed (a network filesystem
// reports none). A run that fails waits `backoffMs`, doubled up to
// `maxBackoffMs`, before the next; a change does not cut that wait short.

import { watch as fsWatch } from "node:fs";
import { basename, dirname } from "node:path";

/**
 * @param {{ dbPath: string, run: () => Promise<{ ok: boolean }>, signal?: AbortSignal,
 *           settleMs?: number, idleMs?: number, backoffMs?: number, maxBackoffMs?: number,
 *           watch?: typeof fsWatch }} args
 *   `run` resolves `{ ok: false }` when rows are still waiting; a throw is
 *   counted the same way. Resolves once `signal` aborts, after the run in
 *   flight ends.
 */
export async function followLedger({
  dbPath, run, signal, settleMs = 250, idleMs = 30_000, backoffMs = 1_000, maxBackoffMs = 30_000, watch = fsWatch,
}) {
  const name = basename(dbPath);
  const ours = new Set([name, `${name}-wal`, `${name}-journal`]);
  let changed = true;
  let wake = null;
  const poke = () => {
    changed = true;
    wake?.();
  };
  const watcher = watch(dirname(dbPath), { persistent: true }, (_kind, file) => {
    if (file == null || ours.has(String(file))) poke();
  });
  watcher.on("error", () => {});
  const onAbort = () => wake?.();
  signal?.addEventListener("abort", onAbort);
  const sleep = (ms, { untilChange }) => new Promise((resolve) => {
    if (signal?.aborted || (untilChange && changed)) return resolve();
    const timer = setTimeout(done, ms);
    function done() {
      clearTimeout(timer);
      wake = null;
      resolve();
    }
    wake = untilChange ? done : () => signal?.aborted && done();
  });

  let failures = 0;
  try {
    while (!signal?.aborted) {
      changed = false;
      let ok = false;
      try {
        ok = (await run())?.ok === true;
      } catch {
        ok = false;
      }
      if (signal?.aborted) break;
      if (ok) {
        failures = 0;
        await sleep(idleMs, { untilChange: true });
        if (signal?.aborted) break;
        await sleep(settleMs, { untilChange: false });
      } else {
        failures += 1;
        await sleep(Math.min(backoffMs * 2 ** (failures - 1), maxBackoffMs), { untilChange: false });
      }
    }
  } finally {
    signal?.removeEventListener("abort", onAbort);
    watcher.close();
  }
}
