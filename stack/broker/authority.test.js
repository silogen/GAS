// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The broker under a signed authority manifest: the floor its ledger keeps
// across restarts, the version on every lease, and the receipt check.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import Database from "better-sqlite3";

import { acceptAuthority, startBroker } from "./server.js";
import { SqliteSink } from "../shared/sqlite_sink.js";
import { startBrokerProcess } from "./test_support.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { commitLineageStart, commitRunAdmit } from "../gateway/tool_plane/broker.js";
import { authorityFixture } from "../shared/authority_test_support.js";
import { digestFile } from "../shared/policy_digest.js";

function ledgerDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-broker-authority-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

let starts = 0;

/** One start of a broker on `dir`'s ledger, in this process: what it does at start, then closed. */
async function startOnce(dir, env) {
  const logs = [];
  starts += 1;
  const gatewaySocket =
    process.platform === "win32" ? `\\\\.\\pipe\\${basename(dir)}-${starts}` : join(dir, `gateway-${starts}.sock`);
  const broker = await startBroker({ dbPath: join(dir, "audit.db"), gatewaySocket, env, log: (...a) => logs.push(a.join(" ")) });
  await broker.close();
  return logs.join("\n");
}

function accepted(dir) {
  const db = new Database(join(dir, "audit.db"), { readonly: true });
  try {
    return db
      .prepare("SELECT data FROM events WHERE event = 'broker.authority_manifest' ORDER BY id")
      .all()
      .map((r) => JSON.parse(r.data).version);
  } finally {
    db.close();
  }
}

function identityFor(session) {
  return new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: "dev", AXIS_TENANT: "t1" });
}

test("the broker records the manifest it accepts and stamps every lease it mints with its version", async (t) => {
  const f = authorityFixture(t, { version: 7 });
  const b = await startBrokerProcess(t, f.env);
  const sink = b.ledger();
  commitLineageStart(sink, { identity: identityFor("s-authority"), env: {} });
  const db = b.db();
  try {
    const rows = db.prepare("SELECT data FROM events WHERE event = 'broker.authority_manifest'").all();
    assert.equal(rows.length, 1);
    const e = JSON.parse(rows[0].data);
    assert.equal(e.version, 7);
    assert.equal(e.files.catalog, digestFile(f.catalog));
    assert.deepEqual(db.prepare("SELECT DISTINCT authority_version FROM leases").all().map((r) => r.authority_version), [7]);
  } finally {
    db.close();
  }
  // The gateway cannot raise or forge the floor.
  sink.emit({ event: "broker.authority_manifest", time: 1, version: 1000, manifest_digest: `sha256:${"0".repeat(64)}` });
  assert.equal(sink.ok(), false);
});

test("v100 accepted, then a validly signed v70 is refused at the next start, and nothing it names is used", async (t) => {
  const f = authorityFixture(t, { version: 100 });
  const dir = ledgerDir(t);
  await startOnce(dir, f.env);
  const v70 = join(f.dir, "v70.manifest.json");
  f.sign({ version: 70, out: v70 });
  const logs = await startOnce(dir, { ...f.env, GAS_AUTHORITY_MANIFEST: v70 });
  assert.match(logs, /authority manifest refused: rollback: version 70 is below the floor 100/);
  assert.match(logs, /catalog pin authority_refused/);
  assert.deepEqual(accepted(dir), [100]);
  await startOnce(dir, f.env);
  assert.deepEqual(accepted(dir), [100, 100]);
});

test("a second manifest under a version the ledger accepted is refused", async (t) => {
  const f = authorityFixture(t, { version: 5 });
  const dir = ledgerDir(t);
  await startOnce(dir, f.env);
  const again = join(f.dir, "again.manifest.json");
  f.sign({ version: 5, out: again, createdBy: "someone else" });
  assert.match(await startOnce(dir, { ...f.env, GAS_AUTHORITY_MANIFEST: again }), /version_reused: version 5 was accepted before/);
  assert.deepEqual(accepted(dir), [5]);
});

test("a new ledger takes the anchors' min_version as its floor", async (t) => {
  const f = authorityFixture(t, { version: 9, minVersion: 10 });
  const dir = ledgerDir(t);
  assert.match(await startOnce(dir, f.env), /rollback: version 9 is below the floor 10/);
  f.sign({ version: 10 });
  await startOnce(dir, f.env);
  assert.deepEqual(accepted(dir), [10]);
});

test("in production the broker does not start without a manifest it accepts", async (t) => {
  const f = authorityFixture(t, { version: 1 });
  const dir = ledgerDir(t);
  // A production start needs a TPM signer and a witness before it reads the
  // manifest (broker.test.js), so the broker's manifest check is called directly.
  const sink = new SqliteSink({ dbPath: join(dir, "audit.db") });
  t.after(() => sink.close());
  const production = { GAS_PROFILE: "production", AXIS_POLICY_DIR: f.policies, AXIS_CATALOG: f.catalog };
  assert.throws(() => acceptAuthority(sink, production, () => {}), /GAS_AUTHORITY_MANIFEST unset/);
  // The fixture's anchors are not root's, so production refuses them.
  assert.throws(() => acceptAuthority(sink, { ...f.env, GAS_PROFILE: "production" }, () => {}), /anchors_insecure/);
  assert.deepEqual(accepted(dir), []);
});

test("before each exec, a policy swapped together with its pin passes on pins alone and is refused under the manifest", async (t) => {
  for (const signed of [false, true]) {
    const f = authorityFixture(t, { version: 1 });
    const b = await startBrokerProcess(t, signed ? f.env : { AXIS_POLICY_DIR: f.policies, AXIS_CATALOG: f.catalog });
    const sink = b.ledger();
    const session = `s-swap-${signed}`;
    const identity = identityFor(session);
    commitLineageStart(sink, { identity, env: {} });
    const { receipt } = commitRunAdmit(sink, { identity, seq: 0, env: {}, argvRedacted: ["bash", "-c", "true"], evidence: [] });
    const swapped = f.tamper(f.policy("axis-policy-readonly"), "# swapped\n");
    const out = await b.helper({ op: "receipt.redeem", command_id: receipt.command_id, session, lease_id: receipt.lease_id, policy_sha256: swapped });
    if (signed) assert.equal(out.error, "policy_not_entitled");
    else assert.equal(out.ok, true, "a pin rewritten with its policy entitles the new policy");
  }
});
