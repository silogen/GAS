// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The proof for one revocation against a real witness over HTTP: the honest
// run beside a check after the revoke, a ledger edited after it was witnessed,
// and a revoke the witness never saw.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { generateKeyPairSync, sign } from "node:crypto";

import { SqliteSink, hashEventData } from "./sqlite_sink.js";
import { LEASE_OP } from "./lease_authority.js";
import { encodeRecord, recordHead } from "./authority_log.js";
import { canonicalJson } from "./canonical_json.js";
import { ENVELOPE } from "./envelope_policy.js";
import { commitTurnChild, retireLeaseCone, retireTurnCone } from "../gateway/tool_plane/broker.js";
import { SoftwareSigner, writeSoftwareKey } from "./ledger_signer.js";
import { WitnessClient } from "./ledger_checkpoint.js";
import { CHECKS, NOT_CHECKS, VERDICT, proveRevocation } from "./revocation_proof.js";
import { BROKER_EVENTS } from "../broker/protocol.js";
import { WitnessStore } from "../witness/store.js";
import { enroll } from "../witness/core.js";
import { createWitness } from "../witness/witnessd.mjs";

const CLI = fileURLToPath(new URL("../scripts/verify_revocation.mjs", import.meta.url));
const run = promisify(execFile);

async function withDesk(fn, { enrolled = true } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "revocation-proof-"));
  const store = new WitnessStore(join(dir, "witness"));
  store.initKey();
  const server = createServer(createWitness({ store, maxSilenceS: 900 }).handle);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const keyFile = join(dir, "desk.key");
  const { publicKeyPem } = writeSoftwareKey(keyFile);
  const witnessKeyFile = join(dir, "witness", "witness-key.pub.pem");
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteSink({ dbPath });
  const cp = sink.createCheckpointer({
    signer: new SoftwareSigner({ keyFile }),
    witness: new WitnessClient({ url: `http://127.0.0.1:${server.address().port}` }),
    witnessPublicKeyPem: readFileSync(witnessKeyFile, "utf8"),
    intervalMs: 0,
  });
  if (enrolled) enroll(store, { ledgerId: cp.ledgerId, publicKeyPem, desk: "test-desk", by: "it-test" });
  await cp.start();
  const auth = sink.leases();
  const witnessUrl = `http://127.0.0.1:${server.address().port}`;
  const desk = {
    dir,
    dbPath,
    sink,
    cp,
    witnessKeyFile,
    witnessUrl,
    witnessKey: readFileSync(witnessKeyFile, "utf8"),
    witnessLatest: () => new WitnessClient({ url: witnessUrl }).latest(cp.ledgerId),
    mint: (id, parent = null) => auth.apply({ command_id: `mint:${id}`, op: LEASE_OP.mint, lease_id: id, parent_lease_id: parent }),
    admitted: (lease_id, command_id) =>
      sink.emit({ event: "axis.toolcall.intent", time: Date.now() / 1000, lease_id, command_id, authority: auth.authorityTip() }),
    // The witness is asked unless the test hands in its answer (null: not asked).
    prove: async (lease_id, { witnessLatest, path = dbPath, ...opts } = {}) => {
      const latest = witnessLatest === undefined ? await desk.witnessLatest().catch(() => null) : witnessLatest;
      const db = new Database(path, { readonly: true });
      try {
        return proveRevocation(db, { lease_id, witnessKeyPem: desk.witnessKey, witnessLatest: latest, ...opts });
      } finally {
        db.close();
      }
    },
  };
  const others = [];
  Object.assign(desk, {
    revoke: (lease_id) => sink.applyLeaseCommand({ command_id: `revoke:${lease_id}`, op: LEASE_OP.revoke, lease_id }),
    /** One check as the broker records it, at the log's tip. */
    check: (event) => sink.emit({ time: Date.now() / 1000, ...event, authority: auth.authorityTip() }),
    grant: (over) =>
      sink.recordPublishGrant({
        repo: "amd/foo",
        remote: "origin",
        ref: "main",
        approval: "approved",
        manifest: [{ path: "MARKER", hash: "sha256:" + "c".repeat(64) }],
        commit_sha: "b".repeat(40),
        precondition: "0".repeat(40),
        ...over,
      }),
    /** The CLI against this desk's witness and key, or with `args` instead: {code, proof, stderr}. */
    cli: async (lease_id, { path = dbPath, args = ["--witness-key", witnessKeyFile, "--witness-url", witnessUrl] } = {}) => {
      const out = await run(process.execPath, [CLI, "--db", path, "--lease", lease_id, ...args]).catch((e) => e);
      return { code: out.code ?? 0, proof: out.stdout ? JSON.parse(out.stdout) : null, stderr: out.stderr };
    },
    /** A second desk of the same witness. */
    otherDesk: async (name) => {
      const key = join(dir, `${name}.key`);
      const pub = writeSoftwareKey(key).publicKeyPem;
      const path = join(dir, `${name}.db`);
      const s = new SqliteSink({ dbPath: path });
      others.push(s);
      const c = s.createCheckpointer({ signer: new SoftwareSigner({ keyFile: key }), witness: new WitnessClient({ url: witnessUrl }), intervalMs: 0 });
      enroll(store, { ledgerId: c.ledgerId, publicKeyPem: pub, desk: name, by: "it-test" });
      await c.start();
      return { dbPath: path, cp: c, mint: (id) => s.leases().apply({ command_id: `mint:${id}`, op: LEASE_OP.mint, lease_id: id }) };
    },
  });
  try {
    await fn(desk);
  } finally {
    for (const s of others) s.close();
    sink.close();
    await new Promise((r) => server.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a revoke the witness holds, with every check on its cone before it, holds", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.admitted("C", "c-1");
    d.admitted("R", "r-1");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    d.mint("X");
    d.admitted("X", "x-1");
    await d.cp.tick("manual");

    const proof = await d.prove("R");
    assert.equal(proof.verdict, VERDICT.holds, JSON.stringify(proof));
    assert.deepEqual(proof.cone.sort(), ["C", "R"]);
    assert.equal(proof.effects.checked, 2, "the unrelated lease X is not counted");
    assert.equal(proof.effects.violations.length, 0);
    assert.equal(proof.witness.reason, "revoke");
    assert.equal(proof.witness.key_pinned, true);
    assert.ok(proof.witness.after_desk_time_s >= 0);
  });
});

test("a check on a child after the revoke is a violation", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    d.admitted("C", "c-late");
    await d.cp.tick("manual");

    const proof = await d.prove("R");
    assert.equal(proof.verdict, VERDICT.violated);
    assert.equal(proof.effects.violations[0].kind, "admitted_after_revoke");
    assert.equal(proof.effects.violations[0].command_id, "c-late");
    assert.ok(proof.effects.violations[0].authority_seq >= proof.revoke.seq);
  });
});

test("a check after the last witnessed checkpoint is not yet witnessed", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.admitted("R", "r-1");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    const receipt = await d.cp.revoked();
    assert.ok(receipt);
    const proof = await d.prove("R");
    assert.equal(proof.verdict, VERDICT.holds, "the admit came before the revoke's checkpoint");

    d.mint("S");
    d.admitted("S", "s-1");
    d.sink.applyLeaseCommand({ command_id: "revoke:S", op: LEASE_OP.revoke, lease_id: "S" });
    // No checkpoint yet for S's revoke: d.cp.revoked() is queued but not awaited.
    const early = await d.prove("S");
    assert.equal(early.verdict, VERDICT.notProven);
    await d.cp.revoked();
    assert.equal((await d.prove("S")).verdict, VERDICT.holds);
  });
});

test("a revoke the witness never saw is not witnessed", async () => {
  await withDesk(
    async (d) => {
      d.mint("R");
      d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
      await d.cp.revoked();
      const proof = await d.prove("R");
      assert.equal(proof.verdict, VERDICT.notProven);
      assert.equal(proof.witness, null);
    },
    { enrolled: false },
  );
});

test("a late check whose event column is relabelled is still judged, from the witnessed data", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    d.admitted("C", "c-late");
    await d.cp.tick("manual");

    const db = new Database(d.dbPath);
    db.prepare("UPDATE events SET event = 'axis.note' WHERE event = 'axis.toolcall.intent'").run();
    db.close();
    const proof = await d.prove("R", { witnessLatest: await d.witnessLatest() });
    assert.equal(proof.verdict, VERDICT.violated, JSON.stringify(proof));
    assert.equal(proof.effects.violations[0].kind, "admitted_after_revoke");
  });
});

test("a ticket check on a grant in the cone counts whatever the publish_grants table says", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.mint("P", "R");
    assert.equal(
      d.sink.recordPublishGrant({
        command_id: "G1",
        publish_lease_id: "P",
        writer_lease_id: "C",
        repo: "amd/foo",
        remote: "origin",
        ref: "main",
        approval: "approved",
        manifest: [{ path: "MARKER", hash: "sha256:" + "c".repeat(64) }],
        commit_sha: "b".repeat(40),
        precondition: "0".repeat(40),
      }).ok,
      true,
    );
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    d.sink.emit({
      event: "axis.ticket.checked",
      time: Date.now() / 1000,
      kind: "publish",
      command_id: "G1",
      grant_id: null,
      ok: true,
      authority: d.sink.leases().authorityTip(),
    });
    await d.cp.tick("manual");
    const latest = await d.witnessLatest();
    assert.equal((await d.prove("R", { witnessLatest: latest })).verdict, VERDICT.violated);

    const db = new Database(d.dbPath);
    db.prepare("UPDATE publish_grants SET publish_lease_id = 'X', writer_lease_id = 'X', lease_id = 'X' WHERE command_id = 'G1'").run();
    db.close();
    assert.equal((await d.prove("R", { witnessLatest: latest })).verdict, VERDICT.violated, "grant's leases rewritten in the table");

    const db2 = new Database(d.dbPath);
    db2.prepare("DELETE FROM publish_grants WHERE command_id = 'G1'").run();
    db2.close();
    assert.equal((await d.prove("R", { witnessLatest: latest })).verdict, VERDICT.violated, "grant's row deleted from the table");
  });
});

test("the CLI does not say holds without the pinned witness key and the witness's latest checkpoint", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.admitted("C", "c-1");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();

    const cases = [
      { args: ["--witness-key", d.witnessKeyFile], missing: ["witness_latest", "ledger_complete"] },
      { args: ["--witness-url", d.witnessUrl], missing: ["witness_key"] },
      { args: [], missing: ["witness_key", "witness_latest", "ledger_complete"] },
    ];
    for (const { args, missing } of cases) {
      await assert.rejects(
        run(process.execPath, [CLI, "--db", d.dbPath, "--lease", "R", ...args]),
        (e) => {
          const proof = JSON.parse(e.stdout);
          assert.equal(e.code, 2, args.join(" "));
          assert.equal(proof.verdict, VERDICT.notProven, args.join(" "));
          assert.deepEqual(proof.gaps.map((g) => g.condition), missing, args.join(" "));
          assert.match(e.stderr, /^not_proven: lease R/);
          return true;
        },
      );
    }
  });
});

test("a ledger edited after it was witnessed is broken, and the CLI exits 1", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.admitted("C", "c-1");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();

    const ok = await run(process.execPath, [CLI, "--db", d.dbPath, "--lease", "R", "--witness-key", d.witnessKeyFile, "--witness-url", d.witnessUrl]);
    assert.equal(JSON.parse(ok.stdout).verdict, VERDICT.holds);
    assert.deepEqual(JSON.parse(ok.stdout).gaps, []);
    assert.match(ok.stderr, /^holds: lease R, revoke witnessed at \S+Z in checkpoint \d+, authority seq \d+ \(the desk says \S+Z\);/);

    const db = new Database(d.dbPath);
    db.prepare("UPDATE events SET data = replace(data, '\"c-1\"', '\"c-X\"') WHERE event = 'axis.toolcall.intent'").run();
    db.close();
    const proof = await d.prove("R");
    assert.equal(proof.verdict, VERDICT.broken);
    assert.match(proof.problems.join("\n"), /events: rows give size/);
    await assert.rejects(
      run(process.execPath, [CLI, "--db", d.dbPath, "--lease", "R", "--witness-key", d.witnessKeyFile]),
      (e) => e.code === 1,
    );
  });
});

/** A copy of the ledger as it is now, as someone keeping an older one would. */
function snapshot(d, name, { live = false } = {}) {
  const path = join(d.dir, name);
  const db = new Database(d.dbPath, { readonly: true });
  try {
    db.prepare("VACUUM INTO ?").run(path);
  } finally {
    db.close();
  }
  if (live) {
    // Put in the live ledger's place: a live one is in WAL mode, a copy never is.
    const copy = new Database(path);
    copy.pragma("journal_mode = WAL");
    copy.close();
  }
  return path;
}

/** Rewrite one event's data and re-chain every later event's prev_hash to match. */
function rewriteEvent(dbPath, id, edit) {
  const db = new Database(dbPath);
  try {
    const rows = db.prepare("SELECT id, data FROM events WHERE id >= ? ORDER BY id").all(id);
    const put = db.prepare("UPDATE events SET data = ? WHERE id = ?");
    let prev = null;
    for (const row of rows) {
      const data = JSON.parse(row.data);
      if (row.id === id) edit(data);
      else data.prev_hash = hashEventData(prev);
      prev = JSON.stringify(data);
      put.run(prev, row.id);
    }
  } finally {
    db.close();
  }
}

/** Rewrite one authority_log record and re-hash the chain from it, so the log verifies on its own. */
function rewriteAuthority(dbPath, seq, edit) {
  const db = new Database(dbPath);
  try {
    const rows = db.prepare("SELECT * FROM authority_log WHERE seq >= ? ORDER BY seq").all(seq);
    let head = db.prepare("SELECT head FROM authority_log WHERE seq = ?").get(seq - 1)?.head ?? "0".repeat(64);
    const put = db.prepare("UPDATE authority_log SET parent_lease_id = @parent_lease_id, prev_hash = @prev_hash, record = @record, head = @head WHERE seq = @seq");
    for (const row of rows) {
      if (row.seq === seq) edit(row);
      row.prev_hash = head;
      row.record = encodeRecord(row);
      row.head = head = recordHead(row.prev_hash, row.record);
      put.run(row);
    }
  } finally {
    db.close();
  }
}

test("a lease that was never revoked is no_revoke", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.admitted("R", "r-1");
    await d.cp.tick("manual");
    assert.equal((await d.prove("R", { witnessLatest: await d.witnessLatest() })).verdict, VERDICT.noRevoke);
  });
});

test("sub-agent leases and their turns are in the revoked cone", async () => {
  await withDesk(async (d) => {
    const env = { ...process.env, GAS_DELEGATE_DEPTH: "3" };
    const child = (parent, subagent) =>
      commitTurnChild(d.sink, { parent_lease_id: parent, envelope: ENVELOPE.ReadOnly, subagent, env });
    d.mint("R");
    d.mint("T", "R");
    const sub = child("T", true);
    assert.equal(sub.minted, true, JSON.stringify(sub));
    const subTurn = child(sub.lease.lease_id, false);
    assert.equal(subTurn.minted, true, JSON.stringify(subTurn));
    d.admitted(sub.lease.lease_id, "sub-1");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();

    const before = await d.prove("R", { witnessLatest: await d.witnessLatest() });
    assert.equal(before.verdict, VERDICT.holds, JSON.stringify(before));
    assert.deepEqual(before.cone.sort(), ["R", "T", sub.lease.lease_id, subTurn.lease.lease_id].sort());
    assert.equal(before.effects.checked, 1);

    d.admitted(subTurn.lease.lease_id, "sub-turn-late");
    await d.cp.tick("manual");
    const after = await d.prove("R", { witnessLatest: await d.witnessLatest() });
    assert.equal(after.verdict, VERDICT.violated);
    assert.equal(after.effects.violations[0].command_id, "sub-turn-late");
  });
});

test("a sub-agent minted under the revoked cone after the revoke never reads as holds", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("T", "R");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    const late = commitTurnChild(d.sink, { parent_lease_id: "T", envelope: ENVELOPE.ReadOnly, subagent: true });
    await d.cp.tick("manual");
    const proof = await d.prove("R", { witnessLatest: await d.witnessLatest() });
    if (late?.minted) {
      assert.equal(proof.verdict, VERDICT.violated, JSON.stringify(proof));
      assert.deepEqual(proof.effects.violations.map((v) => [v.kind, v.lease_id]), [["mint_after_revoke", late.lease.lease_id]]);
    } else {
      assert.equal(proof.verdict, VERDICT.holds, JSON.stringify(proof));
    }
  });
});

test("a staging fence over a source or writer in the cone is a check, and one after the revoke is a violation", async () => {
  await withDesk(async (d) => {
    d.mint("W");
    d.mint("R", "W");
    d.mint("C", "R");
    d.mint("O", "W");
    const fence = (generation, { sources, writers, stamped = true }) =>
      d.sink.emit({
        event: "axis.staging.fence",
        time: Date.now() / 1000,
        lease_id: "W",
        staging_id: "s1",
        generation,
        digest: "sha256:" + "a".repeat(64),
        asking: "O",
        sources,
        writers,
        rule: "self",
        ...(stamped ? { authority: d.sink.leases().authorityTip() } : {}),
      });
    fence(1, { sources: ["C"], writers: ["C"] });
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    fence(2, { sources: ["O"], writers: ["O"] });
    await d.cp.tick("manual");
    const ok = await d.prove("R", { witnessLatest: await d.witnessLatest() });
    assert.equal(ok.verdict, VERDICT.holds, JSON.stringify(ok));
    assert.equal(ok.effects.checked, 1, "a fence over leases outside the cone is not R's");

    fence(3, { sources: ["O", "C"], writers: ["O"] });
    await d.cp.tick("manual");
    const late = await d.prove("R", { witnessLatest: await d.witnessLatest() });
    assert.equal(late.verdict, VERDICT.violated);
    assert.equal(late.effects.violations[0].event, "axis.staging.fence");
  });
});

test("the next turn's release of what an ended turn staged is reported, not a violation; nothing else is excused", async () => {
  // W the work, M the minter, R the turn, C under R, N the next turn.
  const cases = {
    "a turn end": { verdict: VERDICT.holds },
    "a turn that is over": { end: (d) => retireTurnCone(d.sink, "R", [], { over: true }), verdict: VERDICT.holds },
    "a stop": { end: (d) => d.revoke("R"), verdict: VERDICT.violated },
    "a stop whose command row was deleted": {
      end: (d) => {
        d.revoke("R");
        const db = new Database(d.dbPath);
        db.prepare("DELETE FROM lease_commands WHERE lease_id = 'R' AND op = 'revoke'").run();
        db.close();
      },
      verdict: VERDICT.violated,
    },
    "a session's end": { end: (d) => retireLeaseCone(d.sink, "R"), verdict: VERDICT.violated },
    "a stop after the turn end": { then: (d) => retireLeaseCone(d.sink, "R"), verdict: VERDICT.violated },
    "a stop after the release": { after: (d) => retireLeaseCone(d.sink, "R"), verdict: VERDICT.holds },
    "the minter stopped": { then: (d) => d.revoke("M"), verdict: VERDICT.violated },
    "the work stopped": { then: (d) => d.revoke("W"), verdict: VERDICT.violated },
    "the minter stopped after the release": { after: (d) => d.revoke("M"), verdict: VERDICT.holds },
    "the ended turn asking": { fence: { asking: "R" }, verdict: VERDICT.violated },
    "a child of the ended turn as a source": { fence: { sources: ["R", "C"] }, verdict: VERDICT.violated },
    "only a writer, not a source": { fence: { sources: ["N"], writers: ["R"] }, verdict: VERDICT.violated },
    "a call, not a release": { fence: { event: "axis.toolcall.intent", lease_id: "R", command_id: "late" }, verdict: VERDICT.violated },
  };
  for (const [name, c] of Object.entries(cases)) {
    await withDesk(async (d) => {
      d.mint("W");
      d.mint("M", "W");
      d.mint("R", "M");
      d.mint("C", "R");
      d.mint("N", "W");
      (c.end ?? (() => retireTurnCone(d.sink, "R")))(d);
      c.then?.(d);
      await new Promise((r) => setTimeout(r, 2));
      d.check({
        event: "axis.staging.fence",
        lease_id: "W",
        staging_id: "s1",
        generation: 2,
        digest: "sha256:" + "a".repeat(64),
        asking: "N",
        sources: ["R"],
        writers: ["R"],
        rule: "self",
        ...c.fence,
      });
      await new Promise((r) => setTimeout(r, 2));
      c.after?.(d);
      await d.cp.tick("manual");
      const proof = await d.prove("R");
      assert.equal(proof.verdict, c.verdict, `${name}: ${JSON.stringify(proof)}`);
      assert.deepEqual(proof.effects.turn_releases.map((x) => x.generation), c.verdict === VERDICT.holds ? [2] : [], name);
    });
  }
});

test("a confirmed mail sent once its turn was over is reported, not a violation; nothing else is excused", async () => {
  // M the minter, R the turn, C under R.
  const over = (d) => retireTurnCone(d.sink, "R", [], { over: true });
  const cases = {
    "the turn over": { verdict: VERDICT.holds },
    "the turn's lease replaced while it went on": { end: (d) => retireTurnCone(d.sink, "R"), verdict: VERDICT.violated },
    "a stop": { end: (d) => d.revoke("R"), verdict: VERDICT.violated },
    "a stop after the turn was over": { then: (d) => retireLeaseCone(d.sink, "R"), verdict: VERDICT.violated },
    "the minter stopped": { then: (d) => d.revoke("M"), verdict: VERDICT.violated },
    "a stop after the mail": { after: (d) => retireLeaseCone(d.sink, "R"), verdict: VERDICT.holds },
    "not named in turn_over": { check: { turn_over: [] }, verdict: VERDICT.violated },
    "a lease under the turn": { check: { lease_id: "C", writer_lease_id: "C", leases: ["C", "C"], turn_over: ["R", "C"] }, verdict: VERDICT.violated },
    "a file check, not a mail": { check: { kind: "file" }, verdict: VERDICT.violated },
  };
  for (const [name, c] of Object.entries(cases)) {
    await withDesk(async (d) => {
      d.mint("M");
      d.mint("R", "M");
      d.mint("C", "R");
      (c.end ?? over)(d);
      c.then?.(d);
      await new Promise((r) => setTimeout(r, 2));
      d.check({
        event: "axis.ticket.checked",
        check_id: "chk_1",
        kind: "mail",
        stage: "effect",
        grant_id: "g-mail",
        lease_id: "R",
        writer_lease_id: "R",
        turn_over: ["R"],
        ok: true,
        reason: null,
        leases: ["R", "R"],
        ...c.check,
      });
      await new Promise((r) => setTimeout(r, 2));
      c.after?.(d);
      await d.cp.tick("manual");
      const proof = await d.prove("R");
      assert.equal(proof.verdict, c.verdict, `${name}: ${JSON.stringify(proof)}`);
      assert.deepEqual(proof.effects.turn_mails.map((x) => x.check_id), c.verdict === VERDICT.holds ? ["chk_1"] : [], name);
    });
  }
});

test("a check with no authority position holds only when a witnessed checkpoint from before the revoke has it", async () => {
  await withDesk(async (d) => {
    const old = (lease_id, command_id) => d.sink.emit({ event: "axis.receipt.redeemed", time: Date.now() / 1000, lease_id, command_id });
    d.mint("R");
    d.mint("C", "R");
    old("C", "c-1");
    await d.cp.tick("start"); // what an upgraded desk's first start does
    d.mint("S");
    old("S", "s-1"); // no checkpoint between this one and the revoke
    d.revoke("R");
    d.revoke("S");
    await d.cp.revoked();

    const upgraded = await d.prove("R");
    assert.equal(upgraded.verdict, VERDICT.holds, JSON.stringify(upgraded));
    assert.deepEqual([upgraded.effects.unstamped, upgraded.effects.unordered], [1, 0]);

    const unknown = await d.prove("S");
    assert.equal(unknown.verdict, VERDICT.notProven, JSON.stringify(unknown));
    assert.deepEqual(unknown.gaps.map((g) => g.condition), ["checks_ordered"]);

    old("C", "c-late");
    await d.cp.tick("manual");
    assert.equal((await d.prove("R")).verdict, VERDICT.notProven, "one written after the revoke, by a desk that records no position");
  });
});

test("a rewritten prefix is broken: a late admit backdated and the event chain re-hashed", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.admitted("C", "c-1");
    const early = d.sink.leases().authorityTip();
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    d.admitted("C", "c-late");
    await d.cp.tick("manual");
    const latest = await d.witnessLatest();
    assert.equal((await d.prove("R", { witnessLatest: latest })).verdict, VERDICT.violated);

    const db = new Database(d.dbPath, { readonly: true });
    const late = db
      .prepare("SELECT id FROM events WHERE json_extract(data, '$.command_id') = 'c-late'")
      .get().id;
    db.close();
    rewriteEvent(d.dbPath, late, (data) => {
      data.authority = early;
    });
    for (const witnessLatest of [null, latest]) {
      const proof = await d.prove("R", { witnessLatest });
      assert.equal(proof.verdict, VERDICT.broken, JSON.stringify(proof.problems));
      assert.equal(proof.effects.violations.length, 0, "the stamp itself now reads as before the revoke");
      assert.match(proof.problems.join("\n"), /events: rows give size \d+ root/);
    }
  });
});

test("a rewritten prefix is broken: a child moved out of the cone with the authority chain re-hashed", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.mint("X");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    d.admitted("C", "c-late");
    await d.cp.tick("manual");
    const latest = await d.witnessLatest();

    const db = new Database(d.dbPath, { readonly: true });
    const hop = db.prepare("SELECT seq FROM authority_log WHERE type = 'hop' AND lease_id = 'C'").get().seq;
    db.close();
    rewriteAuthority(d.dbPath, hop, (row) => {
      row.parent_lease_id = "X";
    });
    const proof = await d.prove("R", { witnessLatest: latest });
    assert.equal(proof.verdict, VERDICT.broken, JSON.stringify(proof));
    assert.deepEqual(proof.cone, ["R"], "on the rewritten log C is no longer under R");
    assert.match(proof.problems.join("\n"), /authority: rows give size \d+ root/);
    assert.match(proof.problems.join("\n"), /stamped at authority seq \d+ head [0-9a-f]+, the log has/);
  });
});

test("a ledger cut back never holds: a live one is broken, a copy is not proven", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.revoke("R");
    await d.cp.revoked();
    const copy = snapshot(d, "older.db");
    const live = snapshot(d, "older-live.db", { live: true });
    d.admitted("C", "c-late");
    await d.cp.tick("manual");

    assert.equal((await d.prove("R", { path: live, witnessLatest: null })).verdict, VERDICT.notProven, "ledger and key alone cannot tell");
    const cut = await d.prove("R", { path: live });
    assert.equal(cut.verdict, VERDICT.broken);
    assert.match(cut.problems.join("\n"), /events: fewer rows than checkpoint \d+, which the witness holds/);
    assert.equal((await d.cli("R", { path: live })).code, 1);

    const lags = await d.prove("R", { path: copy });
    assert.equal(lags.verdict, VERDICT.notProven, JSON.stringify(lags));
    assert.deepEqual(lags.gaps.map((g) => g.condition), ["ledger_complete"]);
    assert.match(lags.gaps[0].detail, /take a newer copy/);
    assert.equal((await d.cli("R", { path: copy })).code, 2);
  });
});

test("a copy that lags is only not proven while its rows are the witnessed ones", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.admitted("R", "r-1");
    d.revoke("R");
    await d.cp.revoked();
    const copy = snapshot(d, "copy.db");
    d.mint("X");
    await d.cp.tick("manual");
    assert.equal((await d.prove("R", { path: copy })).verdict, VERDICT.notProven);
    const db = new Database(copy);
    db.prepare("UPDATE events SET data = replace(data, '\"r-1\"', '\"r-X\"')").run();
    db.close();
    const edited = await d.prove("R", { path: copy });
    assert.equal(edited.verdict, VERDICT.broken, JSON.stringify(edited));
  });
});

test("a ledger cut back to before the revoke, or with the revoke rewritten, is never no_revoke", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    await d.cp.tick("manual");
    const copy = snapshot(d, "older.db");
    const live = snapshot(d, "older-live.db", { live: true });
    d.revoke("R");
    await d.cp.revoked();

    assert.equal((await d.prove("R", { path: live })).verdict, VERDICT.broken);
    assert.equal((await d.prove("R", { path: copy })).verdict, VERDICT.notProven);
    assert.equal((await d.prove("R", { path: live, witnessLatest: null })).verdict, VERDICT.notProven, "without the witness it is not shown either way");

    const rewritten = snapshot(d, "rewritten.db", { live: true });
    const db = new Database(rewritten);
    const { seq } = db.prepare("SELECT seq FROM authority_log WHERE type = 'revoke'").get();
    db.prepare("UPDATE authority_log SET lease_id = 'elsewhere' WHERE seq = ?").run(seq);
    db.close();
    rewriteAuthority(rewritten, seq, () => {});
    const proof = await d.prove("R", { path: rewritten });
    assert.equal(proof.verdict, VERDICT.broken, JSON.stringify(proof));
    assert.equal(proof.revoke, undefined);
  });
});

test("another desk's checkpoint does not stand in for one that has the revoke", async () => {
  await withDesk(async (d) => {
    const other = await d.otherDesk("other");
    for (let i = 0; i < 6; i += 1) other.mint(`B${i}`);
    await other.cp.tick("manual");
    d.mint("R");
    for (let i = 0; i < 3; i += 1) await d.cp.tick("manual");
    d.cp.halt(); // the revoke never reaches the witness
    d.revoke("R");
    assert.equal((await d.prove("R")).verdict, VERDICT.notProven);

    const from = new Database(other.dbPath, { readonly: true });
    const row = from.prepare("SELECT * FROM ledger_checkpoints ORDER BY seq DESC LIMIT 1").get();
    from.close();
    const db = new Database(d.dbPath);
    db.prepare("UPDATE ledger_checkpoints SET body = ?, body_hash = ?, witness = ? WHERE seq = ?").run(row.body, row.body_hash, row.witness, row.seq);
    db.close();
    const proof = await d.prove("R");
    assert.equal(proof.verdict, VERDICT.broken, JSON.stringify(proof));
    assert.match(proof.problems.join("\n"), /is for ledger/);
    assert.equal((await d.cli("R")).code, 1);
  });
});

test("a witness key that is empty, unreadable or not a key is an input error, never no key", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.revoke("R");
    await d.cp.revoked();
    // A made-up witness: the ledger and the saved checkpoint both carry its signature.
    const latest = await d.witnessLatest();
    const { privateKey } = generateKeyPairSync("ed25519");
    latest.witnessed.signature = sign(null, Buffer.from(canonicalJson(latest.witnessed.statement), "utf8"), privateKey).toString("base64");
    const db = new Database(d.dbPath);
    db.prepare("UPDATE ledger_checkpoints SET witness = ? WHERE seq = ?").run(JSON.stringify(latest.witnessed), latest.seq);
    db.close();
    const saved = join(d.dir, "latest.json");
    writeFileSync(saved, JSON.stringify(latest));
    writeFileSync(join(d.dir, "empty.pem"), "");
    writeFileSync(join(d.dir, "junk.pem"), "not a key\n");

    assert.equal((await d.cli("R", { args: ["--witness-key", d.witnessKeyFile, "--witness-latest", saved] })).code, 1);
    for (const file of ["empty.pem", "junk.pem", "missing.pem"]) {
      const out = await d.cli("R", { args: ["--witness-key", join(d.dir, file), "--witness-latest", saved] });
      assert.deepEqual([out.code, out.proof], [3, null], file);
      assert.match(out.stderr, new RegExp(`witness key .*${file}`));
    }
    await assert.rejects(d.prove("R", { witnessKeyPem: "" }), /witness key/);
    assert.equal((await d.prove("R", { witnessKeyPem: null })).verdict, VERDICT.notProven);
  });
});

test("input errors exit 3, apart from every verdict", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    const bad = join(d.dir, "bad.json");
    writeFileSync(bad, "{");
    for (const args of [["--witness-latest", bad], ["--witness-latest", join(d.dir, "none.json")], ["--no-such-flag"], ["--max-age-s", "soon"]]) {
      assert.equal((await d.cli("R", { args })).code, 3, args.join(" "));
    }
    assert.equal((await d.cli("R", { path: join(d.dir, "none.db") })).code, 3);
    writeFileSync(join(d.dir, "not-a-ledger.db"), "text, not a database file, long enough to be read as a header");
    assert.equal((await d.cli("R", { path: join(d.dir, "not-a-ledger.db") })).code, 3);
  });
});

test("a saved latest checkpoint counts while it is fresh, and a newer one in the ledger is accepted", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.revoke("R");
    await d.cp.revoked();
    const saved = await d.witnessLatest();
    const at = saved.witnessed.statement.witnessed_at;
    d.mint("X");
    await d.cp.tick("manual");

    const moved = await d.prove("R", { witnessLatest: saved });
    assert.equal(moved.verdict, VERDICT.holds, JSON.stringify(moved));
    assert.ok(moved.witness_latest.seq > saved.seq, "the ledger's newer cosigned checkpoint is the reference");

    const older = snapshot(d, "older-live.db", { live: true });
    const db = new Database(older);
    db.prepare("DELETE FROM ledger_checkpoints WHERE seq > ?").run(saved.seq);
    db.close();
    const fresh = await d.prove("R", { path: older, witnessLatest: saved, latestMaxAgeS: 900, now: at + 60 });
    assert.equal(fresh.verdict, VERDICT.holds, JSON.stringify(fresh));
    assert.equal(Math.round(fresh.witness_latest.age_s), 60);
    const week = await d.prove("R", { path: older, witnessLatest: saved, latestMaxAgeS: 900, now: at + 7 * 86400 });
    assert.equal(week.verdict, VERDICT.notProven);
    assert.deepEqual(week.gaps.map((g) => g.condition), ["latest_current"]);
  });
});

test("every kind of check counts: a start, a terminal or a ticket after the revoke is a violation", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.admitted("C", "c-1");
    d.sink.emit({ event: "axis.approval.recorded", time: Date.now() / 1000, lease_id: "C", approval_id: "a-1" });
    d.revoke("R");
    await d.cp.revoked();
    assert.equal((await d.prove("R")).verdict, VERDICT.holds);
    const clean = snapshot(d, "clean.db", { live: true });
    const late = [
      { event: "axis.harness.intent", lease_id: "R", command_id: "harness:1" },
      { event: "axis.harness.redeemed", lease_id: "R", command_id: "harness:1" },
      { event: "axis.service.intent", lease_id: "C", command_id: "service:1" },
      { event: "axis.service.redeemed", lease_id: "C", command_id: "service:1" },
      { event: "axis.terminal.attach", lease_id: "R" },
      { event: "axis.ticket.checked", kind: "ticket", purpose: "fetch", command_id: "c-1", ok: true },
      { event: "axis.ticket.checked", kind: "ticket", purpose: "fetch", command_id: "gone", leases: ["C"], ok: true },
      { event: "axis.ticket.checked", kind: "ticket", purpose: "pull_request", command_id: null, approval_id: "a-1", ok: true },
      { event: "axis.ticket.checked", kind: "person", lease_id: "R", ok: true },
    ];
    for (const event of late) d.check(event);
    await d.cp.tick("manual");
    const proof = await d.prove("R");
    assert.equal(proof.verdict, VERDICT.violated, JSON.stringify(proof));
    assert.deepEqual(proof.effects.violations.map((v) => v.event), late.map((e) => e.event));
    assert.equal((await d.prove("R", { path: clean, witnessLatest: null })).effects.violations.length, 0);
  });
});

test("a yes after the revoke that names no lease keeps the verdict from holds", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.check({ event: "axis.ticket.checked", kind: "ticket", purpose: "fetch", command_id: "early", ok: true });
    d.revoke("R");
    await d.cp.revoked();
    assert.equal((await d.prove("R")).verdict, VERDICT.holds, "one from before the revoke does not matter to it");
    d.check({ event: "axis.ticket.checked", kind: "ticket", purpose: "fetch", command_id: "late", ok: true });
    await d.cp.tick("manual");
    const proof = await d.prove("R");
    assert.equal(proof.verdict, VERDICT.notProven);
    assert.deepEqual(proof.gaps.map((g) => g.condition), ["checks_attributed"]);
  });
});

test("every event only the broker writes is a check or says why it is not one", () => {
  for (const name of BROKER_EVENTS) {
    assert.ok(CHECKS.has(name) !== Object.hasOwn(NOT_CHECKS, name), `${name}: list it in CHECKS or, with the reason, in NOT_CHECKS`);
  }
  for (const name of CHECKS) assert.ok(BROKER_EVENTS.has(name), `${name}: a check the gateway could write itself`);
});

test("a push refused after the revoke and landed anyway is a violation; one the remote turned down is not", async () => {
  for (const [status, verdict] of [["applied", VERDICT.violated], ["rejected", VERDICT.holds], ["stale", VERDICT.holds]]) {
    await withDesk(async (d) => {
      d.mint("W");
      d.mint("R", "W");
      d.mint("C", "W");
      assert.equal(d.grant({ command_id: "G1", publish_lease_id: "R", writer_lease_id: "C" }).ok, true);
      d.admitted("R", "G1");
      d.check({ event: "axis.ticket.checked", kind: "ticket", purpose: "push", command_id: "G1", ok: true });
      d.revoke("R");
      d.check({ event: "axis.ticket.checked", kind: "ticket", purpose: "push", command_id: "G1", ok: false, reason: "lease_not_active" });
      assert.equal(d.sink.consumePublishGrant("G1", { status }).ok, true);
      await d.cp.tick("manual");
      const proof = await d.prove("R");
      assert.equal(proof.verdict, verdict, `${status}: ${JSON.stringify(proof)}`);
      if (status === "applied") {
        assert.equal(proof.effects.violations[0].kind, "applied_after_refusal");
        return;
      }
      assert.equal(proof.effects.not_landed.length, 1);
      // The outcome is outside every checkpoint: relabelled, it no longer matches the log.
      const db = new Database(d.dbPath);
      db.prepare("UPDATE publish_grants SET apply_receipt = replace(apply_receipt, ?, 'stale'), consumed_at = consumed_at + 1").run(status);
      db.close();
      assert.equal((await d.prove("R")).verdict, VERDICT.violated, "an outcome the log does not back counts as landed");
    });
  }
});

test("an apply in flight at the revoke is reported; one with no check at all is a violation", async () => {
  await withDesk(async (d) => {
    d.mint("W");
    d.mint("R", "W");
    d.mint("C", "W");
    for (const [id, c] of [["G1", "1"], ["G2", "2"]]) {
      assert.equal(d.grant({ command_id: id, publish_lease_id: "R", writer_lease_id: "C", commit_sha: c.repeat(40) }).reason, null);
    }
    d.admitted("R", "G1");
    d.revoke("R");
    assert.equal(d.sink.consumePublishGrant("G1", { status: "applied" }).ok, true);
    await d.cp.tick("manual");
    const flight = await d.prove("R");
    assert.equal(flight.verdict, VERDICT.holds, JSON.stringify(flight));
    assert.equal(flight.effects.in_flight.length, 1);
    assert.equal(d.sink.consumePublishGrant("G2", { status: "applied" }).ok, true);
    await d.cp.tick("manual");
    const proof = await d.prove("R");
    assert.equal(proof.verdict, VERDICT.violated);
    assert.deepEqual(proof.effects.violations.map((v) => [v.kind, v.command_id]), [["apply_without_check", "G2"]]);
  });
});

test("a file check finds its command by the grant id, only when that names one command", async () => {
  await withDesk(async (d) => {
    d.mint("W");
    d.mint("R", "W");
    d.mint("C", "W");
    const minted = d.grant({ command_id: "F1", publish_lease_id: "R", writer_lease_id: "C" });
    d.check({ event: "axis.ticket.checked", kind: "file", command_id: null, grant_id: minted.grant.grant_id, ok: true });
    d.revoke("C");
    assert.equal(d.sink.consumePublishGrant("F1", { status: "applied" }).ok, true);
    await d.cp.tick("manual");
    const proof = await d.prove("C");
    assert.equal(proof.verdict, VERDICT.holds, JSON.stringify(proof));
    assert.deepEqual(proof.effects.in_flight.map((f) => f.command_id), ["F1"]);

    // A second command under the same grant id: the check no longer says which it was for.
    d.sink.leases().appendGrant("grant.mint", { command_id: "F2", grant_id: minted.grant.grant_id, publish_lease_id: "W", writer_lease_id: "W" });
    await d.cp.tick("manual");
    const shared = await d.prove("C");
    assert.notEqual(shared.verdict, VERDICT.holds);
    assert.ok(shared.gaps.some((g) => g.condition === "checks_attributed"), JSON.stringify(shared));
  });
});

test("a publish grant minted on the cone after the revoke is a violation", async () => {
  await withDesk(async (d) => {
    d.mint("W");
    d.mint("R", "W");
    d.mint("C", "W");
    d.revoke("R");
    await d.cp.revoked();
    assert.equal(d.grant({ command_id: "G1", publish_lease_id: "R", writer_lease_id: "C" }).ok, false, "the broker refuses it");
    // A broker that did not: its log record, as appendGrant writes it.
    d.sink.leases().appendGrant("grant.mint", { command_id: "G1", publish_lease_id: "R", writer_lease_id: "C" });
    await d.cp.tick("manual");
    const proof = await d.prove("R");
    assert.equal(proof.verdict, VERDICT.violated, JSON.stringify(proof));
    assert.deepEqual(proof.effects.violations.map((v) => v.kind), ["grant_after_revoke"]);
  });
});

test("a ledger written to while it is judged is judged as it was at one moment", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.revoke("R");
    await d.cp.revoked();
    const witnessLatest = await d.witnessLatest();
    const real = new Database(d.dbPath, { readonly: true });
    let wrote = false;
    const db = new Proxy(real, {
      get(target, key) {
        const value = target[key];
        if (key !== "prepare") return typeof value === "function" ? value.bind(target) : value;
        return (sql) => {
          if (!wrote && /FROM events/.test(sql)) {
            wrote = true;
            d.mint("LIVE");
            d.admitted("LIVE", "live-1");
          }
          return target.prepare(sql);
        };
      },
    });
    try {
      const proof = proveRevocation(db, { lease_id: "R", witnessKeyPem: d.witnessKey, witnessLatest });
      assert.equal(wrote, true);
      assert.equal(proof.verdict, VERDICT.holds, JSON.stringify(proof));
    } finally {
      real.close();
    }
  });
});

test("the revoke's time is reported as the desk's word", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.revoke("R");
    await d.cp.revoked();
    const before = await d.prove("R");
    const db = new Database(d.dbPath);
    db.prepare("UPDATE authority_log SET time = time - 86400 WHERE type = 'revoke'").run();
    db.close();
    const after = await d.prove("R");
    assert.equal(after.witness.witnessed_at, before.witness.witnessed_at, "the witness's time does not move");
    assert.equal(Math.round(before.revoke.desk_time - after.revoke.desk_time), 86400);
    assert.equal(after.revoke.time, undefined);
    assert.match((await d.cli("R")).stderr, /^holds: lease R, revoke witnessed at \S+Z .*\(the desk says /);
  });
});

test("a latest checkpoint not cosigned by the pinned witness key is broken", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    const latest = await d.witnessLatest();
    const { privateKey } = generateKeyPairSync("ed25519");
    const forged = {
      ...latest,
      witnessed: {
        statement: latest.witnessed.statement,
        signature: sign(null, Buffer.from(canonicalJson(latest.witnessed.statement), "utf8"), privateKey).toString("base64"),
      },
    };
    const proof = await d.prove("R", { witnessLatest: forged });
    assert.equal(proof.verdict, VERDICT.broken);
    assert.match(proof.problems.join("\n"), /not cosigned by the pinned witness key/);
  });
});
