// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The authority epoch (shared/authority_epoch.js): the ledger's writer stamps a
// turn's lease with what it was granted under and checks it on every admit and
// redeem. Changed, the admit is refused and the lease revoked.

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { copyFileSync, mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteEventSink } from "../sqlite_events.js";
import { SessionIdentity } from "../identity.js";
import { BLOCK_REASON } from "../disposition.js";
import { authorityEpochWithin, commitLineageStart, commitRunAdmit, commitTurnChild, currentAuthorityEpoch } from "../broker.js";
import { redeemReceipt } from "../../../broker/checks.js";
import { authorityEpoch, authorityFiles, epochWithin, normalizeTools, parseStamp, toolId } from "../../../shared/authority_epoch.js";
import { defaultCatalogPath } from "../../../shared/catalog.js";
import { ENVELOPE, selectPolicyForLease } from "../../../shared/envelope_policy.js";
import { LEASE_OP, LEASE_STATE } from "../../../shared/lease_authority.js";

function withSink(fn) {
  const dir = mkdtempSync(join(tmpdir(), "authority-epoch-"));
  const dbPath = join(dir, "audit.db");
  const catalog = join(dir, "catalog.json");
  copyFileSync(defaultCatalogPath(), catalog);
  const sink = new SqliteEventSink({ dbPath });
  try {
    return fn({ sink, dbPath, catalog, env: { AXIS_CATALOG: catalog } });
  } finally {
    sink.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const QA = toolId("qa__ask", { description: "Ask QA", inputSchema: { type: "object" } });
const DOCS = toolId("docs__find", { description: "Find docs", inputSchema: { type: "object" } });

function turnLease(sink, env, tools = [QA]) {
  const identity = new SessionIdentity({ AXIS_SESSION: `s-${randomUUID()}`, AXIS_USER: "dev", AXIS_TENANT: "t1" });
  assert.equal(commitLineageStart(sink, { identity, env }).ok, true);
  const minted = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], tools, env });
  assert.equal(minted.minted, true);
  const call = identity.forCall();
  call.bindLease(minted.lease);
  return { identity: call, minted };
}

const admit = (sink, identity, seq, env, tools) =>
  commitRunAdmit(sink, { identity, seq, env, argvRedacted: ["bash", "-c", "true"], evidence: [], tools });

function events(dbPath, name) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
  } finally {
    db.close();
  }
}

test("a tool id names a tool by its definition; an odd name or an oversized set still counts as a change", () => {
  assert.match(QA, /^qa__ask@[0-9a-f]{16}$/);
  assert.notEqual(toolId("qa__ask", { description: "Ask QA (now with writes)", inputSchema: { type: "object" } }), QA);
  const odd = toolId("weird name/with slash", {});
  assert.match(odd, /^_name\.[0-9a-f]{16}@[0-9a-f]{16}$/);
  assert.deepEqual(normalizeTools([odd]), [odd], "an odd name is kept, not dropped");
  const many = Array.from({ length: 600 }, (_, i) => toolId(`t${i}`, {}));
  const one = normalizeTools(many);
  assert.equal(one.length, 1);
  assert.notDeepEqual(normalizeTools([...many, toolId("t600", {})]), one);
});

test("an epoch holds while the files are the same and no tool is added; a withdrawn tool is fine", () => {
  const granted = authorityEpoch({ tools: [QA, DOCS], env: {} });
  assert.deepEqual(epochWithin(granted, authorityEpoch({ tools: [QA, DOCS], env: {} })), { ok: true, reason: null });
  assert.equal(epochWithin(granted, authorityEpoch({ tools: [QA], env: {} })).ok, true, "withdrawn");
  const added = epochWithin(authorityEpoch({ tools: [QA], env: {} }), granted);
  assert.deepEqual([added.ok, added.reason, added.added], [false, "tools_added", [DOCS]]);
  const moved = epochWithin(granted, authorityEpoch({ tools: [QA, DOCS], env: { AXIS_CATALOG: "/nonexistent/catalog.json" } }));
  assert.deepEqual([moved.ok, moved.reason], [false, "files_changed"]);
  assert.equal(epochWithin(granted, { files: granted.files, tools: [] }, { checkTools: false }).ok, true);
});

test("the writer stamps a turn's lease with its epoch, and a child minted under it inherits it", () => {
  withSink(({ sink, env }) => {
    const { minted } = turnLease(sink, env);
    const row = sink.leases().get(minted.lease.lease_id);
    const stamp = parseStamp(row.authority_epoch);
    assert.deepEqual(stamp.tools, [QA]);
    assert.equal(stamp.id, minted.epoch);
    assert.equal(stamp.id, currentAuthorityEpoch(sink, { tools: [QA], env }).id);
    const child = randomUUID();
    const r = sink.applyLeaseCommand({ command_id: `mint:${child}`, op: LEASE_OP.mint, lease_id: child, parent_lease_id: row.lease_id, envelope: ENVELOPE.ReadOnly });
    assert.equal(r.ok, true);
    assert.equal(sink.leases().get(child).authority_epoch, row.authority_epoch);
    assert.equal(sink.leases().integrityReport().ok, true, "the stamp is in the authority log");
  });
});

test("unchanged, or with a tool withdrawn, the lease's calls are admitted", () => {
  withSink(({ sink, env }) => {
    const { identity } = turnLease(sink, env, [QA, DOCS]);
    assert.equal(admit(sink, identity, 0, env, [QA, DOCS]).admission.run, true);
    assert.equal(admit(sink, identity, 1, env, [QA]).admission.run, true);
    assert.equal(authorityEpochWithin(sink, { granted: parseStamp(sink.leases().get(identity.lineage.lease_id).authority_epoch), tools: [QA], env }).ok, true);
  });
});

test("a mint after the loaded files changed is refused, so the old grant is not stamped with the new digest", () => {
  withSink(({ sink, catalog, env }) => {
    sink.loadedAuthorityFiles = authorityFiles(env);
    const { identity, minted } = turnLease(sink, env);
    assert.equal(parseStamp(sink.leases().get(minted.lease.lease_id).authority_epoch).files, sink.loadedAuthorityFiles);
    writeFileSync(catalog, readFileSync(catalog, "utf8").replace(/\s*$/, "\n "));
    const again = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], tools: [QA], env });
    assert.equal(again.minted, false);
    assert.equal(again.reason, "authority_changed");
    assert.equal(sink.leases().get(minted.lease.lease_id).state, LEASE_STATE.ACTIVE, "refusing the mint leaves the first lease");
  });
});

test("a catalog change refuses the lease's next call as authority_changed, revokes the lease, and records why", () => {
  withSink(({ sink, dbPath, catalog, env }) => {
    const { identity, minted } = turnLease(sink, env);
    assert.equal(admit(sink, identity, 0, env, [QA]).admission.run, true);
    writeFileSync(catalog, readFileSync(catalog, "utf8").replace(/\s*$/, "\n "));
    const out = admit(sink, identity, 1, env, [QA]);
    assert.equal(out.admission.run, false);
    assert.equal(out.admission.block_reason, BLOCK_REASON.authority_changed);
    assert.equal(out.admission.policyAdmission.reason, "authority_changed");
    assert.equal(out.authorityChanged, "files_changed");
    assert.notEqual(sink.leases().get(minted.lease.lease_id).state, LEASE_STATE.ACTIVE);
    const [row] = events(dbPath, "axis.authority.changed");
    assert.deepEqual([row.lease_id, row.reason, row.granted, row.revoked], [minted.lease.lease_id, "files_changed", minted.epoch, true]);
    assert.equal(admit(sink, identity, 2, env, [QA]).admission.block_reason, BLOCK_REASON.lease_revoked, "revoked, it stays refused");
    assert.equal(sink.leases().integrityReport().ok, true);
  });
});

test("an outside tool offered after the lease was granted refuses its next call (tools_added)", () => {
  withSink(({ sink, dbPath, env }) => {
    const { identity } = turnLease(sink, env, [QA]);
    const out = admit(sink, identity, 0, env, [QA, DOCS]);
    assert.equal(out.admission.block_reason, BLOCK_REASON.authority_changed);
    const [row] = events(dbPath, "axis.authority.changed");
    assert.deepEqual([row.reason, row.added], ["tools_added", [DOCS]]);
  });
});

test("the helper's redeem refuses a receipt once the files its lease was granted under changed", () => {
  withSink(({ sink, catalog, env }) => {
    const { identity, minted } = turnLease(sink, env);
    const receipt = (seq) => {
      const r = admit(sink, identity, seq, env, [QA]);
      assert.equal(r.admission.run, true);
      return () =>
        redeemReceipt(
          sink,
          {
            command_id: r.receipt.command_id,
            session: identity.session,
            lease_id: minted.lease.lease_id,
            policy_sha256: selectPolicyForLease({ envelope: minted.lease.envelope, axis: [] }, env).policyDigest,
          },
          { env },
        );
    };
    const first = receipt(0);
    const late = receipt(1);
    assert.equal(first().ok, true);
    writeFileSync(catalog, readFileSync(catalog, "utf8").replace(/\s*$/, "\n "));
    assert.deepEqual(late(), { ok: false, reason: "authority_changed" });
  });
});
