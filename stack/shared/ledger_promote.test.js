// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Moving a ledger to a new writer (freeze §8.6): the clean move, and each
// refusal that leaves the source as it was.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  closeSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteSink } from "./sqlite_sink.js";
import { LEASE_OP } from "./lease_authority.js";
import { SoftwareSigner, writeSoftwareKey } from "./ledger_signer.js";
import { PromoteRefused, openersOf, promoteLedger } from "./ledger_promote.js";
import { readTombstone } from "./ledger_tombstone.js";
import { stateRootFromAuditDb } from "./state_namespace.js";
import { remember, walletPathFromAuditDb } from "./wallet.js";

async function desk(fn) {
  const dir = mkdtempSync(join(tmpdir(), "promote-"));
  mkdirSync(join(dir, "home"));
  mkdirSync(join(dir, "var"));
  const keyFile = join(dir, "desk.key");
  writeSoftwareKey(keyFile);
  const w = {
    dir,
    old: join(dir, "home", "audit.db"),
    next: join(dir, "var", "audit.db"),
    signer: new SoftwareSigner({ keyFile }),
    /** A session on the old ledger: a root and a child, a wallet, a workspace file. */
    async session({ stop = true } = {}) {
      const sink = new SqliteSink({ dbPath: w.old });
      sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
      sink.applyLeaseCommand({ command_id: "mint:C", op: LEASE_OP.mint, lease_id: "C", parent_lease_id: "R" });
      sink.emit({ event: "axis.toolcall", time: Date.now() / 1000, note: "w-1" });
      remember(walletPathFromAuditDb(w.old), "test|t|/w", { lease_id: "R" });
      const state = stateRootFromAuditDb(w.old, {});
      mkdirSync(join(state, "C"), { recursive: true });
      writeFileSync(join(state, "C", "notes.txt"), "kept");
      const cp = sink.createCheckpointer({ signer: w.signer, intervalMs: 0 });
      await cp.start();
      if (stop) await cp.stop("stop");
      sink.close();
    },
    edit(sql) {
      const db = new Database(w.old);
      db.prepare(sql).run();
      db.close();
    },
    promote(extra = {}) {
      return promoteLedger({ source: w.old, target: w.next, openers: () => [], ...extra });
    },
  };
  try {
    await fn(w);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function refused(w, promise, re) {
  await assert.rejects(promise, (e) => e instanceof PromoteRefused && re.test(e.message));
  assert.ok(!existsSync(w.next), "no target is left behind");
  assert.deepEqual(readdirSync(join(w.dir, "var")), []);
  assert.equal(readTombstone(w.old), null, "the source is not fenced");
}

test("a cleanly stopped ledger moves with its wallet and state tree, and its old path is fenced", async () => {
  await desk(async (w) => {
    await w.session();
    const m = await w.promote();
    assert.equal(m.checkpoint.reason, "stop");
    assert.equal(m.leases.rows, 2);
    assert.equal(readFileSync(join(stateRootFromAuditDb(w.next, {}), "C", "notes.txt"), "utf8"), "kept");
    assert.ok(existsSync(walletPathFromAuditDb(w.next)));
    assert.ok(existsSync(m.source_kept_at));

    const t = readTombstone(w.old);
    assert.equal(t.moved_to, w.next);
    assert.equal(t.ledger_id, m.ledger_id);
    const fenced = new SqliteSink({ dbPath: w.old });
    assert.ok(fenced.moved());
    assert.equal(fenced.ok(), false);
    assert.match(fenced.health().lastError, /moved to .*fenced/);
    fenced.close();

    const moved = new SqliteSink({ dbPath: w.next });
    assert.equal(moved.ledgerId(), m.ledger_id);
    assert.equal(moved.integrity().ok, true);
    moved.close();

    await assert.rejects(w.promote(), /moved to/);
  });
});

test("with a broker the ledger goes to its writer, and the wallet and state tree to the gateway", async () => {
  await desk(async (w) => {
    await w.session();
    mkdirSync(join(w.dir, "gateway"));
    const gateway = join(w.dir, "gateway", "audit.db");
    const m = await w.promote({ sideTarget: gateway });
    assert.equal(m.leases.rows, 2);
    assert.ok(existsSync(w.next));
    assert.ok(!existsSync(walletPathFromAuditDb(w.next)), "the wallet is not the broker's");
    assert.ok(existsSync(walletPathFromAuditDb(gateway)));
    assert.equal(readFileSync(join(stateRootFromAuditDb(gateway, {}), "C", "notes.txt"), "utf8"), "kept");
    assert.equal(readTombstone(w.old).moved_to, w.next);
  });
});

test("a ledger the gateway wrote moves to the broker; its wallet and state tree stay where they are", async () => {
  await desk(async (w) => {
    await w.session();
    const m = await w.promote({ sideTarget: w.old });
    assert.ok(existsSync(w.next));
    assert.ok(existsSync(walletPathFromAuditDb(w.old)));
    assert.equal(readFileSync(join(stateRootFromAuditDb(w.old, {}), "C", "notes.txt"), "utf8"), "kept");
    assert.ok(!existsSync(walletPathFromAuditDb(w.next)));
    assert.equal(readTombstone(w.old).moved_to, w.next);
    assert.ok(existsSync(m.source_kept_at));
  });
});

test("a ledger whose gateway did not stop cleanly stays where it is", async () => {
  await desk(async (w) => {
    await w.session({ stop: false });
    await refused(w, w.promote(), /"start", not a stop/);
  });
});

test("a ledger something still has open stays where it is", async () => {
  await desk(async (w) => {
    await w.session();
    await refused(w, w.promote({ openers: () => [4242] }), /open in pid 4242/);
  });
});

test("an opener that appears after the first check stops the promotion, and the source is put back as it was", async () => {
  await desk(async (w) => {
    await w.session();
    // The checks after the first: right after the fence, after the copy, and just before the handoff.
    for (const [late, re] of [
      [2, /open in pid 4242/],
      [3, /changed while it was copied/],
      [4, /changed during the promotion/],
    ]) {
      let calls = 0;
      await refused(w, w.promote({ openers: () => (++calls >= late ? [4242] : []) }), re);
      assert.equal(calls, late, `refused at check ${late}`);
      assert.deepEqual(readdirSync(join(w.dir, "home")).filter((n) => n.includes(".moved-") || n.includes("tombstone")), []);
      const back = new SqliteSink({ dbPath: w.old });
      assert.equal(back.ok(), true);
      assert.equal(back.integrity().ok, true);
      back.close();
    }
    assert.equal((await w.promote()).leases.rows, 2, "and it moves once nothing holds it");
  });
});

test("while it is promoted the source's path is fenced: a gateway that opens it then is refused", async () => {
  await desk(async (w) => {
    await w.session();
    let during = null;
    let calls = 0;
    const m = await w.promote({
      openers: () => {
        if (++calls === 2) {
          const late = new SqliteSink({ dbPath: w.old });
          during = { moved: late.moved(), message: late.health().lastError };
          late.close();
        }
        return [];
      },
    });
    assert.equal(during.moved.promoting_to, w.next);
    assert.match(during.message, /is being moved to .*held at .*\.moved-/);
    assert.equal(readTombstone(w.old).moved_to, w.next);
    assert.ok(existsSync(m.source_kept_at));
  });
});

test("a process that opened the ledger under the name the fence replaced still holds it", { skip: process.platform !== "linux" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "openers-"));
  const ledger = join(dir, "audit.db");
  writeFileSync(ledger, "ledger");
  const fd = openSync(ledger, "r");
  try {
    linkSync(ledger, join(dir, "held.db"));
    writeFileSync(join(dir, "tombstone"), "tombstone");
    renameSync(join(dir, "tombstone"), ledger);
    assert.ok(openersOf([join(dir, "held.db")]).includes(process.pid));
    assert.ok(!openersOf([ledger]).includes(process.pid), "the tombstone is not what it holds");
  } finally {
    closeSync(fd);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a ledger whose STATE or rows were edited is not moved", async () => {
  await desk(async (w) => {
    await w.session();
    w.edit("UPDATE leases SET lease_epoch = lease_epoch + 1 WHERE lease_id = 'C'");
    await refused(w, w.promote(), /STATE does not match the authority log \(lease C lease_epoch\)/);
  });
  await desk(async (w) => {
    await w.session();
    w.edit("UPDATE events SET data = data || ' ' WHERE id = (SELECT MIN(id) FROM events)");
    await refused(w, w.promote(), /do not reproduce checkpoint/);
  });
});

test("promote never overwrites a target", async () => {
  await desk(async (w) => {
    await w.session();
    writeFileSync(w.next, "someone else's");
    await assert.rejects(w.promote(), /already exists/);
    assert.equal(readFileSync(w.next, "utf8"), "someone else's");
    assert.equal(readTombstone(w.old), null);
  });
});
