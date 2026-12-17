// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

import { followLedger } from "./ledger_follow.js";

async function follower({ runMs = 0, ...opts } = {}, results = []) {
  const dir = await mkdtemp(join(tmpdir(), "ledger-follow-"));
  const dbPath = join(dir, "audit.db");
  await writeFile(dbPath, "");
  const runs = [];
  const stop = new AbortController();
  const done = followLedger({
    dbPath,
    signal: stop.signal,
    settleMs: 50,
    idleMs: 60_000,
    backoffMs: 40,
    maxBackoffMs: 100,
    ...opts,
    run: async () => {
      runs.push(Date.now());
      if (runMs) await sleep(runMs);
      const r = results.shift();
      if (r instanceof Error) throw r;
      return r ?? { ok: true };
    },
  });
  await sleep(100);
  return {
    dir, dbPath, runs,
    stop: async () => {
      stop.abort();
      await done;
      await rm(dir, { recursive: true, force: true });
    },
  };
}

test("it runs once at the start, then after a write to the ledger or its write-ahead log, not to another file", async () => {
  const f = await follower();
  try {
    assert.equal(f.runs.length, 1, "the start");
    await writeFile(join(f.dir, "notes.txt"), "x");
    await sleep(200);
    assert.equal(f.runs.length, 1, "another file in the directory is not the ledger");
    await appendFile(`${f.dbPath}-wal`, "commit");
    await sleep(300);
    assert.equal(f.runs.length, 2, "a commit to the write-ahead log");
    await appendFile(f.dbPath, "checkpoint");
    await sleep(300);
    assert.equal(f.runs.length, 3, "a write to the ledger itself");
  } finally {
    await f.stop();
  }
});

test("a burst of commits is one run once the writes settle, and a commit during a run is not missed", async () => {
  const f = await follower();
  try {
    for (let i = 0; i < 5; i += 1) {
      await appendFile(`${f.dbPath}-wal`, `commit ${i}`);
      await sleep(5);
    }
    await sleep(300);
    assert.equal(f.runs.length, 2, "five commits, one run");
  } finally {
    await f.stop();
  }

  const g = await follower({ runMs: 150 });
  try {
    await sleep(150);
    assert.equal(g.runs.length, 1, "the start's run is over");
    await appendFile(`${g.dbPath}-wal`, "a");
    await sleep(100);
    assert.equal(g.runs.length, 2, "the run for the first commit has started");
    await appendFile(`${g.dbPath}-wal`, "b");
    await sleep(450);
    assert.equal(g.runs.length, 3, "a commit while it ran gets its own run");
  } finally {
    await g.stop();
  }
});

test("a failed run is retried after a backoff that doubles up to its limit; a thrown error counts as failed; success resets it", async () => {
  const f = await follower({}, [{ ok: false }, new Error("receiver down"), { ok: false }, { ok: false }]);
  try {
    await sleep(500);
    assert.ok(f.runs.length >= 5, `retried without a change (${f.runs.length} runs)`);
    const gaps = f.runs.slice(1, 5).map((t, i) => t - f.runs[i]);
    assert.ok(gaps[0] >= 35 && gaps[1] >= 75 && gaps[2] >= 95 && gaps[3] >= 95, `40, 80, 100, 100 ms: ${gaps}`);
    const after = f.runs.length;
    await sleep(250);
    assert.equal(f.runs.length, after, "caught up: it waits for a change");
  } finally {
    await f.stop();
  }
});

test("with no change for idleMs it runs anyway, for a change a watch did not report", async () => {
  const f = await follower({ idleMs: 150 });
  try {
    await sleep(450);
    assert.ok(f.runs.length >= 3, `${f.runs.length} runs in 550 ms with idleMs 150`);
  } finally {
    await f.stop();
  }
});

test("an abort ends it after the run in flight, and nothing runs after", async () => {
  let inFlight = 0;
  let maxInFlight = 0;
  const dir = await mkdtemp(join(tmpdir(), "ledger-follow-"));
  const dbPath = join(dir, "audit.db");
  await writeFile(dbPath, "");
  const stop = new AbortController();
  let runs = 0;
  const done = followLedger({
    dbPath, signal: stop.signal, settleMs: 10, idleMs: 20,
    run: async () => {
      runs += 1;
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await sleep(60);
      inFlight -= 1;
      return { ok: true };
    },
  });
  try {
    await sleep(30);
    stop.abort();
    await done;
    assert.equal(inFlight, 0, "the run in flight ended first");
    assert.equal(maxInFlight, 1, "never two runs at once");
    const ended = runs;
    await appendFile(`${dbPath}-wal`, "late");
    await sleep(100);
    assert.equal(runs, ended, "stopped means stopped");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
