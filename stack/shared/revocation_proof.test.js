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
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { generateKeyPairSync, sign } from "node:crypto";

import { SqliteSink, hashEventData } from "./sqlite_sink.js";
import { LEASE_OP } from "./lease_authority.js";
import { encodeRecord, recordHead } from "./authority_log.js";
import { canonicalJson } from "./canonical_json.js";
import { ENVELOPE } from "./envelope_policy.js";
import { commitTurnChild } from "../gateway/tool_plane/broker.js";
import { SoftwareSigner, writeSoftwareKey } from "./ledger_signer.js";
import { WitnessClient } from "./ledger_checkpoint.js";
import { VERDICT, proveRevocation } from "./revocation_proof.js";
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
    prove: (lease_id, { witnessLatest = null, path = dbPath } = {}) => {
      const db = new Database(path, { readonly: true });
      try {
        return proveRevocation(db, { lease_id, witnessKeyPem: desk.witnessKey, witnessLatest });
      } finally {
        db.close();
      }
    },
  };
  try {
    await fn(desk);
  } finally {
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

    const proof = d.prove("R");
    assert.equal(proof.verdict, VERDICT.holds, JSON.stringify(proof));
    assert.deepEqual(proof.cone.sort(), ["C", "R"]);
    assert.equal(proof.effects.checked, 2, "the unrelated lease X is not counted");
    assert.equal(proof.effects.violations.length, 0);
    assert.equal(proof.witness.reason, "revoke");
    assert.equal(proof.witness.key_pinned, true);
    assert.ok(proof.witness.revoke_to_witness_s >= 0);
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

    const proof = d.prove("R");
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
    const proof = d.prove("R");
    assert.equal(proof.verdict, VERDICT.holds, "the admit came before the revoke's checkpoint");

    d.mint("S");
    d.admitted("S", "s-1");
    d.sink.applyLeaseCommand({ command_id: "revoke:S", op: LEASE_OP.revoke, lease_id: "S" });
    // No checkpoint yet for S's revoke: d.cp.revoked() is queued but not awaited.
    const early = d.prove("S");
    assert.equal(early.verdict, VERDICT.notWitnessed);
    await d.cp.revoked();
    assert.equal(d.prove("S").verdict, VERDICT.holds);
  });
});

test("a revoke the witness never saw is not witnessed", async () => {
  await withDesk(
    async (d) => {
      d.mint("R");
      d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
      await d.cp.revoked();
      const proof = d.prove("R");
      assert.equal(proof.verdict, VERDICT.notWitnessed);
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
    const proof = d.prove("R", { witnessLatest: await d.witnessLatest() });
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
    assert.equal(d.prove("R", { witnessLatest: latest }).verdict, VERDICT.violated);

    const db = new Database(d.dbPath);
    db.prepare("UPDATE publish_grants SET publish_lease_id = 'X', writer_lease_id = 'X', lease_id = 'X' WHERE command_id = 'G1'").run();
    db.close();
    assert.equal(d.prove("R", { witnessLatest: latest }).verdict, VERDICT.violated, "grant's leases rewritten in the table");

    const db2 = new Database(d.dbPath);
    db2.prepare("DELETE FROM publish_grants WHERE command_id = 'G1'").run();
    db2.close();
    assert.equal(d.prove("R", { witnessLatest: latest }).verdict, VERDICT.violated, "grant's row deleted from the table");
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
      { args: ["--witness-key", d.witnessKeyFile], missing: [/latest checkpoint was not consulted/] },
      { args: ["--witness-url", d.witnessUrl], missing: [/key was not pinned/] },
      { args: [], missing: [/key was not pinned/, /latest checkpoint was not consulted/] },
    ];
    for (const { args, missing } of cases) {
      await assert.rejects(
        run(process.execPath, [CLI, "--db", d.dbPath, "--lease", "R", ...args]),
        (e) => {
          const proof = JSON.parse(e.stdout);
          assert.equal(e.code, 2, args.join(" "));
          assert.equal(proof.verdict, VERDICT.notWitnessed, args.join(" "));
          assert.equal(proof.not_shown.length, missing.length, args.join(" "));
          for (const m of missing) assert.match(proof.not_shown.join("\n"), m);
          assert.match(e.stderr, /^not_witnessed: lease R/);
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
    assert.equal(JSON.parse(ok.stdout).not_shown, undefined);
    assert.match(ok.stderr, /^holds: lease R, revoke at authority seq \d+, witnessed in checkpoint \d+;/);

    const db = new Database(d.dbPath);
    db.prepare("UPDATE events SET data = replace(data, '\"c-1\"', '\"c-X\"') WHERE event = 'axis.toolcall.intent'").run();
    db.close();
    const proof = d.prove("R");
    assert.equal(proof.verdict, VERDICT.broken);
    assert.match(proof.problems.join("\n"), /events: rows give size/);
    await assert.rejects(
      run(process.execPath, [CLI, "--db", d.dbPath, "--lease", "R", "--witness-key", d.witnessKeyFile]),
      (e) => e.code === 1,
    );
  });
});

/** A copy of the ledger as it is now, as someone keeping an older one would. */
function snapshot(d, name) {
  const path = join(d.dir, name);
  const db = new Database(d.dbPath, { readonly: true });
  try {
    db.prepare("VACUUM INTO ?").run(path);
  } finally {
    db.close();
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
    assert.equal(d.prove("R", { witnessLatest: await d.witnessLatest() }).verdict, VERDICT.noRevoke);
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

    const before = d.prove("R", { witnessLatest: await d.witnessLatest() });
    assert.equal(before.verdict, VERDICT.holds, JSON.stringify(before));
    assert.deepEqual(before.cone.sort(), ["R", "T", sub.lease.lease_id, subTurn.lease.lease_id].sort());
    assert.equal(before.effects.checked, 1);

    d.admitted(subTurn.lease.lease_id, "sub-turn-late");
    await d.cp.tick("manual");
    const after = d.prove("R", { witnessLatest: await d.witnessLatest() });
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
    const proof = d.prove("R", { witnessLatest: await d.witnessLatest() });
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
    const ok = d.prove("R", { witnessLatest: await d.witnessLatest() });
    assert.equal(ok.verdict, VERDICT.holds, JSON.stringify(ok));
    assert.equal(ok.effects.checked, 1, "a fence over leases outside the cone is not R's");

    fence(3, { sources: ["O", "C"], writers: ["O"] });
    await d.cp.tick("manual");
    const late = d.prove("R", { witnessLatest: await d.witnessLatest() });
    assert.equal(late.verdict, VERDICT.violated);
    assert.equal(late.effects.violations[0].event, "axis.staging.fence");
  });
});

test("a check in the cone with no authority position is broken, never holds", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.sink.emit({ event: "axis.receipt.redeemed", time: Date.now() / 1000, lease_id: "C", command_id: "c-1" });
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    const proof = d.prove("R", { witnessLatest: await d.witnessLatest() });
    assert.equal(proof.verdict, VERDICT.broken);
    assert.equal(proof.effects.unstamped, 1);
    assert.match(proof.problems.join("\n"), /carry no authority position/);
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
    assert.equal(d.prove("R", { witnessLatest: latest }).verdict, VERDICT.violated);

    const db = new Database(d.dbPath, { readonly: true });
    const late = db
      .prepare("SELECT id FROM events WHERE json_extract(data, '$.command_id') = 'c-late'")
      .get().id;
    db.close();
    rewriteEvent(d.dbPath, late, (data) => {
      data.authority = early;
    });
    for (const witnessLatest of [null, latest]) {
      const proof = d.prove("R", { witnessLatest });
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
    const proof = d.prove("R", { witnessLatest: latest });
    assert.equal(proof.verdict, VERDICT.broken, JSON.stringify(proof));
    assert.deepEqual(proof.cone, ["R"], "on the rewritten log C is no longer under R");
    assert.match(proof.problems.join("\n"), /authority: rows give size \d+ root/);
    assert.match(proof.problems.join("\n"), /stamped at authority seq \d+ head [0-9a-f]+, the log has/);
  });
});

test("a ledger cut back to before the late check is caught only with the witness's latest checkpoint", async () => {
  await withDesk(async (d) => {
    d.mint("R");
    d.mint("C", "R");
    d.sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await d.cp.revoked();
    const older = snapshot(d, "older.db");
    d.admitted("C", "c-late");
    await d.cp.tick("manual");
    const latest = await d.witnessLatest();

    assert.equal(d.prove("R", { path: older }).verdict, VERDICT.holds, "ledger and key alone cannot tell");
    const proof = d.prove("R", { path: older, witnessLatest: latest });
    assert.equal(proof.verdict, VERDICT.broken);
    assert.match(proof.problems.join("\n"), /against witnessed checkpoint \d+: events: rows give size/);
    await assert.rejects(
      run(process.execPath, [CLI, "--db", older, "--lease", "R", "--witness-key", d.witnessKeyFile, "--witness-url", d.witnessUrl]),
      (e) => e.code === 1 && JSON.parse(e.stdout).verdict === VERDICT.broken,
    );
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
    const proof = d.prove("R", { witnessLatest: forged });
    assert.equal(proof.verdict, VERDICT.broken);
    assert.match(proof.problems.join("\n"), /not cosigned by the pinned witness key/);
  });
});
