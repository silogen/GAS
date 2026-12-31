// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a lease was granted under (shared/authority_epoch.js): the ledger's
// writer stamps each lease with its row, whether it was approved, and on a
// turn's lease the outside tools offered. An edit of the catalog revokes only
// the leases that no longer fit it; the rest carry on, and a re-admitted turn
// carries the children that still fit under its new lease.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { copyFileSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteEventSink } from "../sqlite_events.js";
import { SessionIdentity } from "../identity.js";
import { BLOCK_REASON } from "../disposition.js";
import {
  authorityStatus,
  carryChildren,
  commitCatalogChildren,
  commitLineageStart,
  commitRunAdmit,
  commitTurnChild,
  currentAuthority,
  outsideAuthority,
  recordLeaseDependencies,
  retireLeaseCone,
  sweepAuthority,
  webAuthority,
} from "../broker.js";
import { liveLease, redeemReceipt } from "../../../broker/checks.js";
import {
  STAMP_KIND,
  authorityCatalog,
  authorityId,
  leaseFits,
  leaseRows,
  normalizeTools,
  overlapCatalogs,
  parseStamp,
  rowDigest,
  stampText,
  toolId,
  toolsAdded,
} from "../../../shared/authority_epoch.js";
import { defaultCatalogPath, loadCatalogFile } from "../../../shared/catalog.js";
import { ENVELOPE, selectPolicyForEnvelope, selectPolicyForLease } from "../../../shared/envelope_policy.js";
import { LEASE_END, LEASE_OP, LEASE_STATE } from "../../../shared/lease_authority.js";
import { digestFile } from "../../../shared/policy_digest.js";
import { policyTracker, rulesDigest } from "../../../shared/policy_versions.js";
import { DEFAULT_RULES } from "../../../shared/admission/factory.js";

const QA = toolId("qa__ask", { description: "Ask QA", inputSchema: { type: "object" } });
const DOCS = toolId("docs__find", { description: "Find docs", inputSchema: { type: "object" } });

function withWriter(fn) {
  const dir = mkdtempSync(join(tmpdir(), "authority-epoch-"));
  const dbPath = join(dir, "audit.db");
  const catalog = join(dir, "catalog.json");
  copyFileSync(defaultCatalogPath(), catalog);
  const loaded = loadCatalogFile(catalog);
  const env = { AXIS_CATALOG: catalog };
  let sink = new SqliteEventSink({ dbPath });
  sink.authorityCatalog = authorityCatalog(loaded, { path: catalog });
  const edit = (change) => {
    const raw = JSON.parse(readFileSync(catalog, "utf8"));
    raw.rows = change(raw.rows);
    // The session block names only rows the catalog has.
    const kept = new Set(raw.rows.map((r) => r.label));
    for (const k of ["ceiling", "default"]) if (raw.session) raw.session[k] = raw.session[k].filter((l) => kept.has(l));
    writeFileSync(catalog, JSON.stringify(raw, null, 2));
  };
  // A writer that starts again loads the file as it is then.
  const restart = () => {
    sink.close();
    sink = new SqliteEventSink({ dbPath });
    sink.authorityCatalog = authorityCatalog(loadCatalogFile(catalog), { path: catalog });
    return sink;
  };
  try {
    return fn({ sink: () => sink, dbPath, catalog, loaded, env, edit, restart });
  } finally {
    sink.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const decision = (row) => ({
  label: row.label,
  role_id: row.role_id,
  mint: true,
  reason: "selected",
  envelope: row.envelope,
  egress: row.egress ?? [],
  axis: row.axis ?? [],
  project: "local",
});

// A turn of `category` with the catalog children `labels` minted under it.
function turn(sink, { loaded, env }, { category = "Testing", labels = ["Investigation", "Testing"], tools = [QA] } = {}) {
  const identity = new SessionIdentity({ AXIS_SESSION: `s-${randomUUID()}`, AXIS_USER: "dev", AXIS_TENANT: "t1" });
  assert.equal(commitLineageStart(sink, { identity, env }).ok, true);
  const row = loaded.rows.find((r) => r.label === category);
  const minted = commitTurnChild(sink, { identity, envelope: row.envelope, egress: [], category, catalog: loaded, tools, env });
  assert.equal(minted.minted, true);
  const children = commitCatalogChildren(sink, {
    parent_lease_id: minted.lease.lease_id,
    decisions: loaded.rows.filter((r) => labels.includes(r.label)).map(decision),
    env,
  });
  const byLabel = Object.fromEntries(children.filter((c) => c.mint).map((c) => [c.label, c.lease_id]));
  assert.deepEqual(Object.keys(byLabel).sort(), [...labels].sort());
  return { identity, turnLease: minted.lease.lease_id, children: byLabel };
}

const onLease = (identity, lease) => {
  const call = identity.forCall();
  call.bindLease(lease);
  return call;
};

const admit = (sink, identity, seq, env, tools = [QA]) =>
  commitRunAdmit(sink, { identity, seq, env, argvRedacted: ["bash", "-c", "true"], evidence: [], tools });

function events(dbPath, name) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
  } finally {
    db.close();
  }
}

const state = (sink, id) => sink.leases().get(id).state;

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

test("a stamp names its kind, row, approval and, on a turn's lease only, its tools", () => {
  const row = rowDigest(loadCatalogFile(defaultCatalogPath()), "Testing");
  const t = parseStamp(stampText({ kind: STAMP_KIND.turn, label: "Testing", row, approved: true, tools: [QA, DOCS] }));
  assert.deepEqual(t, { v: 3, kind: "turn", label: "Testing", row, approved: true, tools: [DOCS, QA].sort() });
  assert.equal(parseStamp(stampText({ kind: STAMP_KIND.turn, row })).row, null, "no row version without a row");
  assert.deepEqual(parseStamp(stampText({ kind: STAMP_KIND.child, label: "Testing", tools: [QA] })).tools, []);
  assert.equal(parseStamp(JSON.stringify({ files: "sha256:x", tools: [] })), null, "a stamp of another version is none");
  assert.throws(() => stampText({ kind: "root" }));
  assert.deepEqual(toolsAdded(t, [QA]), [], "a withdrawn tool is fine");
  assert.deepEqual(toolsAdded(parseStamp(stampText({ kind: STAMP_KIND.turn, tools: [QA] })), [QA, DOCS]), [DOCS]);
});

test("a lease fits while its row grants what it holds; widening or another row's edit changes nothing", () => {
  const catalog = loadCatalogFile(defaultCatalogPath());
  const rows = (change) => ({ ...catalog, rows: catalog.rows.map((r) => change(r) ?? r) });
  const testing = { envelope: "ExecuteLocal", egress: [], axis: ["rocm"] };
  const child = { kind: STAMP_KIND.child, label: "Testing", approved: false };
  const fits = (cat, lease = testing, stamp = child) => leaseFits(lease, stamp, cat);
  assert.equal(fits(catalog).ok, true);
  assert.equal(fits(rows((r) => (r.label === "Investigation" ? { ...r, envelope: "ExecuteLocal" } : null))).ok, true, "another row");
  assert.equal(fits(rows((r) => (r.label === "Testing" ? { ...r, envelope: "WriteCapable" } : null))).ok, false, "own row widened: the lease's axis is no longer the row's own envelope's");
  assert.equal(fits({ ...catalog, rows: catalog.rows.filter((r) => r.label !== "Testing") }).reason, "row_removed");
  assert.equal(fits(rows((r) => (r.label === "Testing" ? { ...r, envelope: "ReadOnly" } : null))).reason, "envelope_narrowed");
  assert.deepEqual(fits(rows((r) => (r.label === "Testing" ? { ...r, axis: [] } : null))), {
    ok: false,
    reason: "axis_narrowed",
    changed: { field: "axis", granted: ["rocm"], current: [] },
  });
  const needsApproval = rows((r) => (r.label === "Testing" ? { ...r, approval: "require_approval" } : null));
  assert.equal(fits(needsApproval).reason, "approval_required");
  assert.equal(fits(needsApproval, testing, { ...child, approved: true }).ok, true, "minted on an approval, it holds");
  assert.equal(leaseFits(testing, null, catalog).ok, true, "unstamped: held by the lease above it");
  assert.equal(leaseFits(testing, child, null).ok, true, "no catalog loaded");
});

test("the catalog in force is the loaded one narrowed by the file: the overlap of both, nothing for a file that does not parse", () => {
  const loaded = loadCatalogFile(defaultCatalogPath());
  const wider = { ...loaded, rows: loaded.rows.map((r) => (r.label === "Investigation" ? { ...r, envelope: "WriteCapable" } : r)) };
  const narrower = { ...loaded, rows: loaded.rows.map((r) => (r.label === "Testing" ? { ...r, envelope: "ReadOnly", approval: "require_approval" } : r)) };
  const row = (cat, label) => cat.rows.find((r) => r.label === label);
  assert.equal(row(overlapCatalogs(loaded, wider), "Investigation").envelope, "ReadOnly", "a widening waits for a writer to load it");
  assert.equal(row(overlapCatalogs(loaded, narrower), "Testing").envelope, "ReadOnly");
  assert.equal(row(overlapCatalogs(loaded, narrower), "Testing").approval, "require_approval");
  assert.deepEqual(overlapCatalogs(loaded, null).rows, []);
  assert.notEqual(authorityId(loaded, { label: "Testing" }), authorityId(narrower, { label: "Testing" }));
  assert.equal(authorityId(loaded, { label: "Remediation" }), authorityId(narrower, { label: "Remediation" }), "an approval for another row holds");
  assert.notEqual(authorityId(loaded, { label: "Remediation", tools: [QA] }), authorityId(loaded, { label: "Remediation" }));
});

test("a row's approver is part of what an approval is asked under, and the overlap keeps the narrower one", () => {
  const loaded = loadCatalogFile(defaultCatalogPath());
  const ruled = (rule) => ({ ...loaded, schema_version: 2, rows: loaded.rows.map((r) => (r.label === "Testing" ? { ...r, approver: rule } : r)) });
  const testing = (cat) => ({ id: authorityId(cat, { label: "Testing" }), row: rowDigest(cat, "Testing") });
  const [none, self, approvers] = [loaded, ruled("self"), ruled("approvers")].map(testing);
  assert.notEqual(self.id, none.id);
  assert.notEqual(self.id, approvers.id, "self to approvers: a pending approval is asked again");
  assert.notEqual(approvers.id, none.id);
  // A row without a rule digests as it did before rows had one.
  const r = loaded.rows.find((x) => x.label === "Testing");
  const before = {
    envelope: r.envelope,
    egress: r.egress,
    axis: [...r.axis].sort(),
    approval: r.approval,
  };
  assert.equal(none.row, `sha256:${createHash("sha256").update(JSON.stringify(before)).digest("hex")}`);

  const row = (cat, label) => cat.rows.find((x) => x.label === label);
  for (const [a, b, want] of [
    [ruled("self"), ruled("approvers"), "approvers"],
    [ruled("approvers"), ruled("self"), "approvers"],
    [ruled("self"), loaded, undefined],
    [loaded, ruled("self"), undefined],
    [ruled("self"), ruled("self"), "self"],
  ]) {
    const overlap = overlapCatalogs(a, b);
    assert.equal(row(overlap, "Testing").approver, want, `${row(a, "Testing").approver} with ${row(b, "Testing").approver}`);
    assert.equal(Object.hasOwn(row(overlap, "Testing"), "approver"), want !== undefined, "no rule is no field, not an undefined one");
  }
});

test("a row's limits are part of its digest, the overlap keeps the lower of each, and an edit of them revokes nothing", () => {
  const loaded = loadCatalogFile(defaultCatalogPath());
  const limited = (limits) => ({ ...loaded, schema_version: 2, rows: loaded.rows.map((r) => (r.label === "Testing" ? { ...r, limits } : r)) });
  assert.notEqual(rowDigest(limited({ cpus: 2 }), "Testing"), rowDigest(loaded, "Testing"));
  assert.notEqual(authorityId(limited({ cpus: 2 }), { label: "Testing" }), authorityId(limited({ cpus: 4 }), { label: "Testing" }));
  assert.equal(rowDigest(limited({ cpus: 2 }), "Investigation"), rowDigest(loaded, "Investigation"), "another row's digest holds");

  const row = (cat, label) => cat.rows.find((x) => x.label === label);
  assert.deepEqual(row(overlapCatalogs(limited({ cpus: 2, tasks: 64 }), limited({ cpus: 4, memory_mb: 1024 })), "Testing").limits, {
    cpus: 2,
    tasks: 64,
    memory_mb: 1024,
  });
  assert.deepEqual(row(overlapCatalogs(loaded, limited({ cpus: 2 })), "Testing").limits, { cpus: 2 }, "a lowering on disk is in force at once");
  assert.deepEqual(row(overlapCatalogs(limited({ cpus: 2 }), loaded), "Testing").limits, { cpus: 2 }, "dropping them waits for a writer to load it");
  assert.equal(Object.hasOwn(row(overlapCatalogs(loaded, loaded), "Testing"), "limits"), false);

  const lease = { envelope: "ExecuteLocal", egress: [], axis: ["rocm"] };
  assert.equal(leaseFits(lease, { kind: STAMP_KIND.child, label: "Testing", approved: false }, limited({ cpus: 1 })).ok, true);
});

test("leaseRows: the rows of a lease and each lease above it, nearest first, as their stamps name them", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { turnLease, children } = turn(sink, w);
    const labels = (id, catalog = w.loaded) => leaseRows(sink.leases(), catalog, id).map((r) => r.label);
    assert.deepEqual(labels(children.Investigation), ["Investigation", "Testing"]);
    assert.deepEqual(labels(turnLease), ["Testing"]);
    const root = sink.leases().get(turnLease).parent_lease_id;
    assert.ok(root);
    assert.deepEqual(labels(root), [], "the work-root has no row");
    const without = { ...w.loaded, rows: w.loaded.rows.filter((r) => r.label !== "Testing") };
    assert.deepEqual(labels(children.Investigation, without), ["Investigation"], "a row the catalog lacks adds none");
    assert.deepEqual(labels(children.Investigation, null), []);
    assert.deepEqual(labels("no-such-lease"), []);
    assert.deepEqual(labels(null), []);
  });
});

test("the writer stamps every lease it mints with its own row", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { turnLease, children } = turn(sink, w);
    const stamp = (id) => parseStamp(sink.leases().get(id).authority_epoch);
    const row = (label) => rowDigest(w.loaded, label);
    assert.deepEqual(stamp(turnLease), { v: 3, kind: "turn", label: "Testing", row: row("Testing"), approved: false, tools: [QA] });
    assert.deepEqual(stamp(children.Investigation), { v: 3, kind: "child", label: "Investigation", row: row("Investigation"), approved: false, tools: [] });
    assert.deepEqual(stamp(children.Testing), { v: 3, kind: "child", label: "Testing", row: row("Testing"), approved: false, tools: [] });
    assert.equal(sink.leases().integrityReport().ok, true, "the stamp is in the authority log");
  });
});

test("an edit of the Testing row revokes only the leases it no longer fits: Investigation carries on", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { identity, turnLease, children } = turn(sink, w, { category: "Investigation" });
    const inv = onLease(identity, sink.leases().get(children.Investigation));
    const tst = onLease(identity, sink.leases().get(children.Testing));
    assert.equal(admit(sink, tst, 0, w.env).admission.run, true);
    w.edit((rows) => rows.map((r) => (r.label === "Testing" ? { ...r, envelope: "ReadOnly", axis: [] } : r)));
    const refused = admit(sink, tst, 1, w.env);
    assert.equal(refused.admission.block_reason, BLOCK_REASON.authority_changed);
    assert.equal(refused.authorityRevoked, children.Testing);
    assert.equal(admit(sink, inv, 2, w.env).admission.run, true, "Investigation is not under the Testing row");
    assert.equal(state(sink, turnLease), LEASE_STATE.ACTIVE);
    assert.equal(state(sink, children.Investigation), LEASE_STATE.ACTIVE);
    const changed = events(w.dbPath, "axis.authority.changed");
    assert.deepEqual(changed.map((e) => [e.lease_id, e.reason, e.label, e.revoked]), [[children.Testing, "envelope_narrowed", "Testing", true]]);
    const [e] = changed;
    assert.equal(e.granted, rowDigest(w.loaded, "Testing"), "the row version it was granted under");
    assert.equal(e.current, rowDigest(sink.authorityCatalog.current().catalog, "Testing"), "and the one in force now");
    assert.notEqual(e.granted, e.current);
    assert.equal(e.catalog, sink.authorityCatalog.current().digest);
    assert.deepEqual(e.changed, { field: "envelope", granted: "ExecuteLocal", current: "ReadOnly" });
    assert.equal(e.lease_epoch, 1, "a revoke does not bump the lease's epoch");
    assert.equal(admit(sink, tst, 3, w.env).admission.block_reason, BLOCK_REASON.authority_changed, "it stays refused as changed");
    assert.equal(sink.leases().integrityReport().ok, true);
  });
});

test("an edit that widens a row, or touches no granted field, revokes nothing", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { identity, children } = turn(sink, w);
    w.edit((rows) => rows.map((r) => (r.label === "Investigation" ? { ...r, envelope: "ExecuteLocal", description: "wider" } : r)));
    assert.deepEqual(sweepAuthority(sink, w.env), []);
    assert.equal(admit(sink, onLease(identity, sink.leases().get(children.Investigation)), 0, w.env).admission.run, true);
    assert.equal(events(w.dbPath, "axis.authority.changed").length, 0);
  });
});

test("a row that now asks for approval revokes the leases minted without one", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { turnLease, children } = turn(sink, w);
    w.edit((rows) => rows.map((r) => (r.label === "Testing" ? { ...r, approval: "require_approval" } : r)));
    assert.deepEqual(sweepAuthority(sink, w.env).sort(), [turnLease, children.Testing].sort());
    assert.equal(authorityStatus(sink, { lease_id: children.Investigation, tools: [QA], env: w.env }).reason, "revoked", "under the revoked turn");
    for (const e of events(w.dbPath, "axis.authority.changed")) {
      assert.equal(e.reason, "approval_required");
      assert.deepEqual(e.changed, { field: "approval", granted: "allow", current: "require_approval" });
    }
  });
});

test("a catalog that no longer parses grants nothing: every stamped lease with a row is revoked", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { turnLease } = turn(sink, w);
    writeFileSync(w.catalog, "{ not json");
    assert.ok(sweepAuthority(sink, w.env).includes(turnLease));
  });
});

test("a writer that restarts checks the leases it finds against the file as it is now", () => {
  withWriter((w) => {
    const { identity, children } = turn(w.sink(), w, { category: "Investigation" });
    w.edit((rows) => rows.filter((r) => r.label !== "Testing").map((r, i) => ({ ...r, role_id: i })));
    const sink = w.restart();
    assert.deepEqual(sweepAuthority(sink, w.env), [children.Testing]);
    assert.equal(admit(sink, onLease(identity, sink.leases().get(children.Investigation)), 0, w.env).admission.run, true);
  });
});

test("a writer that restarts after the upgrade revokes every lease stamped under the lease model before siblings, and keeps the work root", () => {
  withWriter((w) => {
    const { turnLease, children } = turn(w.sink(), w, { category: "Investigation" });
    const root = w.sink().leases().get(turnLease).parent_lease_id;
    const preSibling = (kind, label) =>
      JSON.stringify({ v: 2, kind, label, row: rowDigest(w.loaded, label), approved: false, tools: [] });
    const mint = (parent, kind, label, envelope) => {
      const lease_id = randomUUID();
      const r = w.sink().applyLeaseCommand({
        command_id: `mint:${lease_id}`,
        op: LEASE_OP.mint,
        lease_id,
        parent_lease_id: parent,
        envelope,
        egress: [],
        axis: [],
        policy_digest: null,
        authority_epoch: preSibling(kind, label),
      });
      assert.equal(r.ok, true, r.code);
      return lease_id;
    };
    const oldTurn = mint(root, STAMP_KIND.turn, "Investigation", "ReadOnly");
    const oldChild = mint(oldTurn, STAMP_KIND.child, "Testing", "ExecuteLocal");
    assert.deepEqual(leaseFits(w.sink().leases().get(oldChild), parseStamp(preSibling("child", "Testing")), w.loaded), {
      ok: false,
      reason: "lease_model_changed",
      changed: { field: "stamp", granted: 2, current: 3 },
    });
    const sink = w.restart();
    assert.deepEqual(sweepAuthority(sink, w.env).sort(), [oldTurn, oldChild].sort());
    for (const id of [oldTurn, oldChild]) assert.notEqual(state(sink, id), LEASE_STATE.ACTIVE);
    for (const id of [root, turnLease, children.Investigation, children.Testing]) assert.equal(state(sink, id), LEASE_STATE.ACTIVE);
    assert.deepEqual(
      events(w.dbPath, "axis.authority.changed").map((e) => [e.lease_id, e.reason]).sort(),
      [[oldTurn, "lease_model_changed"], [oldChild, "lease_model_changed"]].sort(),
    );
    assert.equal(authorityStatus(sink, { lease_id: oldChild, env: w.env }).reason, "revoked");
  });
});

test("an outside tool offered after the turn's lease was granted revokes that lease (tools_added)", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { identity, turnLease } = turn(sink, w, { labels: [] });
    const call = onLease(identity, sink.leases().get(turnLease));
    assert.equal(admit(sink, call, 0, w.env, [QA]).admission.run, true);
    const out = admit(sink, call, 1, w.env, [QA, DOCS]);
    assert.equal(out.admission.block_reason, BLOCK_REASON.authority_changed);
    const [row] = events(w.dbPath, "axis.authority.changed");
    assert.deepEqual([row.reason, row.added], ["tools_added", [DOCS]]);
  });
});

test("re-admitting a turn carries the children that still fit, with their grant and stamp, and ends the rest", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { identity, turnLease, children } = turn(sink, w);
    w.edit((rows) => rows.map((r) => (r.label === "Testing" ? { ...r, approval: "require_approval" } : r)));
    assert.equal(authorityStatus(sink, { lease_id: turnLease, tools: [QA], env: w.env }).ok, false);
    const again = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], category: "Testing", catalog: w.loaded, tools: [QA], env: w.env });
    assert.equal(again.minted, true);
    const moved = carryChildren(sink, { from_lease_id: turnLease, to_lease_id: again.lease.lease_id, tools: [QA], env: w.env });
    assert.deepEqual(moved.carried.map((c) => [c.from, c.label]), [[children.Investigation, "Investigation"]]);
    assert.deepEqual(moved.dropped.map((d) => [d.lease_id, d.reason]), [[children.Testing, "revoked"]], "the sweep already revoked it");
    const carried = sink.leases().get(moved.carried[0].to);
    const before = sink.leases().get(children.Investigation);
    assert.equal(carried.parent_lease_id, again.lease.lease_id);
    assert.equal(carried.state, LEASE_STATE.ACTIVE);
    assert.deepEqual([carried.envelope, carried.egress, carried.authority_epoch], [before.envelope, before.egress, before.authority_epoch]);
    assert.notEqual(before.state, LEASE_STATE.ACTIVE, "the old child ends");
    assert.equal(admit(sink, onLease(identity, carried), 0, w.env).admission.run, true);
    const [link] = events(w.dbPath, "axis.authority.carried");
    assert.deepEqual([link.lease_id, link.from_lease_id, link.from_parent_lease_id], [carried.lease_id, before.lease_id, turnLease]);
    assert.deepEqual([link.lease_epoch, link.from_lease_epoch], [before.lease_epoch + 1, before.lease_epoch], "it continues the old one's epoch");
    assert.equal(carried.lease_epoch, before.lease_epoch + 1);
    assert.equal(link.granted, rowDigest(w.loaded, "Investigation"));
    assert.deepEqual(carryChildren(sink, { from_lease_id: turnLease, to_lease_id: again.lease.lease_id, tools: [QA], env: w.env }).carried, [], "once");
    assert.equal(sink.leases().integrityReport().ok, true);
  });
});

test("work received from leases an edit replaced still stands once the turn is re-admitted and its children carried; a stop of one afterwards does not", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { identity, turnLease, children } = turn(sink, w);
    const root = sink.leases().get(turnLease).parent_lease_id;
    const sibling = randomUUID();
    assert.equal(sink.applyLeaseCommand({ command_id: `mint:${sibling}`, op: "mint", lease_id: sibling, parent_lease_id: root, envelope: ENVELOPE.ExecuteLocal }).ok, true);
    const received = [turnLease, children.Investigation];
    assert.equal(recordLeaseDependencies(sink, { lease_id: sibling, sources: received.map((lease_id) => ({ lease_id, commits: [] })) }).ok, true);

    w.edit((rows) => rows.map((r) => (r.label === "Testing" ? { ...r, approval: "require_approval" } : r)));
    assert.equal(authorityStatus(sink, { lease_id: turnLease, tools: [QA], env: w.env }).ok, false);
    const again = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], category: "Testing", catalog: w.loaded, tools: [QA], succeeds: turnLease, env: w.env });
    assert.equal(again.minted, true);
    const moved = carryChildren(sink, { from_lease_id: turnLease, to_lease_id: again.lease.lease_id, tools: [QA], env: w.env });
    assert.deepEqual(moved.carried.map((c) => c.from), [children.Investigation]);
    retireLeaseCone(sink, turnLease, { end: LEASE_END.replaced });
    for (const id of received) assert.equal(sink.leases().endedNormally(id), true, id);
    assert.equal(liveLease(sink, sibling).ok, true, "replaced and carried, not stopped");

    retireLeaseCone(sink, children.Investigation);
    assert.deepEqual([liveLease(sink, sibling).reason, liveLease(sink, sibling).dependency], ["dependency_not_active", children.Investigation]);
  });
});

test("a turn whose own lease holds stopped work: a sibling that received none keeps its web grant, and no lease of the turn sends to an outside tool", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { turnLease } = turn(sink, w, { labels: [] });
    const root = sink.leases().get(turnLease).parent_lease_id;
    const minted = commitCatalogChildren(sink, {
      parent_lease_id: root,
      turn_lease_id: turnLease,
      decisions: w.loaded.rows.filter((r) => ["Investigation", "Testing"].includes(r.label)).map(decision),
      env: w.env,
    });
    const ids = Object.fromEntries(minted.filter((m) => m.mint).map((m) => [m.label, m.lease_id]));
    const siblings = Object.values(ids);
    assert.equal(siblings.length, 2);
    const web = () => webAuthority(sink, { turn_id: turnLease, siblings, tools: [QA], env: w.env })?.map((g) => g.lease_id) ?? null;
    const outside = () =>
      outsideAuthority(sink, { turn_id: turnLease, siblings, offered: "qa__ask", tool: QA, tools: [QA], env: w.env })?.grants.map((g) => g.lease_id) ?? null;
    assert.deepEqual(web(), [turnLease, ...siblings]);
    assert.deepEqual(outside(), [turnLease, ...siblings]);

    assert.equal(recordLeaseDependencies(sink, { lease_id: turnLease, sources: [{ lease_id: ids.Testing, commits: [] }] }).ok, true);
    retireLeaseCone(sink, ids.Testing);
    assert.equal(liveLease(sink, turnLease).reason, "dependency_not_active");
    assert.deepEqual(web(), [ids.Investigation], "neither the turn's own lease nor the one stopped");
    assert.equal(outside(), null);

    retireLeaseCone(sink, turnLease);
    assert.equal(web(), null, "the turn itself is stopped");
  });
});

test("lease_epoch is the version of the turn's authority since the work started: each replacement continues it", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { identity, turnLease } = turn(sink, w, { labels: [] });
    const epoch = (id) => sink.leases().get(id).lease_epoch;
    const readmit = (from) => {
      const r = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], category: "Testing", catalog: w.loaded, tools: [QA], succeeds: from, env: w.env });
      assert.equal(r.minted, true);
      return r.lease.lease_id;
    };
    assert.equal(epoch(turnLease), 1);
    w.edit((rows) => rows.map((r) => (r.label === "Testing" ? { ...r, axis: [] } : r)));
    assert.equal(authorityStatus(sink, { lease_id: turnLease, tools: [QA], env: w.env }).ok, false);
    const second = readmit(turnLease);
    assert.equal(epoch(second), 2);
    assert.equal(epoch(turnLease), 1, "the revoked lease keeps its epoch");
    w.edit((rows) => rows.map((r) => (r.label === "Testing" ? { ...r, axis: [], envelope: "ReadOnly" } : r)));
    assert.equal(authorityStatus(sink, { lease_id: second, tools: [QA], env: w.env }).ok, false);
    const third = readmit(second);
    assert.equal(epoch(third), 3);
    // Each lease row names the one it replaced, so the count reads without the log.
    const chain = [];
    for (let id = third; id; id = sink.leases().get(id).succeeds) chain.push([id, epoch(id)]);
    assert.deepEqual(chain, [[third, 3], [second, 2], [turnLease, 1]]);
    assert.equal(sink.leases().integrityReport().ok, true, "the log replays to the same epochs and links");
  });
});

test("a lease that still fits is not succeeded: the new lease starts its own count", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { identity, turnLease } = turn(sink, w, { labels: [] });
    const r = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], category: "Testing", catalog: w.loaded, tools: [QA], succeeds: turnLease, env: w.env });
    assert.equal(r.lease.lease_epoch, 1);
    assert.equal(sink.leases().get(r.lease.lease_id).succeeds, null);
    const otherRoot = randomUUID();
    assert.equal(sink.applyLeaseCommand({ command_id: `mint:${otherRoot}`, op: "mint", lease_id: otherRoot }).ok, true);
    const stray = sink.applyLeaseCommand({ command_id: `mint:${randomUUID()}`, op: "mint", lease_id: randomUUID(), parent_lease_id: otherRoot, succeeds: turnLease });
    assert.equal(stray.ok, false, "never a lease of other work");
  });
});

test("a turn whose lease still fits is not re-admitted", () => {
  withWriter((w) => {
    const sink = w.sink();
    const { identity, turnLease } = turn(sink, w);
    const again = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], category: "Testing", catalog: w.loaded, tools: [QA], env: w.env });
    assert.equal(carryChildren(sink, { from_lease_id: turnLease, to_lease_id: again.lease.lease_id, tools: [QA], env: w.env }).reason, "still_granted");
  });
});

test("an approval is asked under its own row: an edit of another row keeps its id", () => {
  withWriter((w) => {
    const sink = w.sink();
    const before = currentAuthority(sink, { label: "Remediation", tools: [QA] }).id;
    w.edit((rows) => rows.map((r) => (r.label === "Testing" ? { ...r, envelope: "ReadOnly" } : r)));
    assert.equal(currentAuthority(sink, { label: "Remediation", tools: [QA] }).id, before);
    w.edit((rows) => rows.map((r) => (r.label === "Remediation" ? { ...r, envelope: "ExecuteLocal" } : r)));
    assert.notEqual(currentAuthority(sink, { label: "Remediation", tools: [QA] }).id, before);
  });
});

test("a new turn after an edit is granted no more than the narrowed row", () => {
  withWriter((w) => {
    const sink = w.sink();
    w.edit((rows) => rows.map((r) => (r.label === "Testing" ? { ...r, envelope: "ReadOnly", axis: [] } : r)));
    const identity = new SessionIdentity({ AXIS_SESSION: `s-${randomUUID()}`, AXIS_USER: "dev", AXIS_TENANT: "t1" });
    assert.equal(commitLineageStart(sink, { identity, env: w.env }).ok, true);
    const minted = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], category: "Testing", catalog: w.loaded, tools: [QA], env: w.env });
    assert.equal(minted.envelope, ENVELOPE.ReadOnly);
    const kids = commitCatalogChildren(sink, { parent_lease_id: minted.lease.lease_id, decisions: w.loaded.rows.filter((r) => r.label === "Testing").map(decision), env: w.env });
    const lease = kids[0].lease_id ? sink.leases().get(kids[0].lease_id) : null;
    assert.ok(!lease || (lease.envelope === ENVELOPE.ReadOnly && lease.axis.length === 0));
  });
});

// A copy of the shipped policy files and admission rules a test may edit.
function withPolicies(fn) {
  const policies = mkdtempSync(join(tmpdir(), "authority-epoch-policies-"));
  try {
    const halo = join(defaultCatalogPath(), "../../platforms/halo");
    for (const f of readdirSync(halo).filter((n) => /^(axis-policy-.*|axis-capabilities|lease-limits)\.(yaml|digest)$/.test(n))) {
      copyFileSync(join(halo, f), join(policies, f));
    }
    const rules = join(policies, "rules.yaml");
    copyFileSync(DEFAULT_RULES, rules);
    return fn({ policies, rules });
  } finally {
    rmSync(policies, { recursive: true, force: true });
  }
}

const tighten = (path) => writeFileSync(path, `${readFileSync(path, "utf8").trimEnd()}\n# tightened\n`);

test("the writer records each policy file's version once, and each change after, without moving lease_epoch", () => {
  withWriter((w) =>
    withPolicies(({ policies, rules }) => {
      const env = { ...w.env, AXIS_POLICY_DIR: policies, ADMISSION_RULES: rules };
      const sink = w.sink();
      sink.policyVersions = policyTracker(env, { since: {} });
      sweepAuthority(sink, env);
      const [first] = events(w.dbPath, "axis.policy.changed");
      assert.deepEqual(first.changed.map((c) => c.from), first.changed.map(() => null));
      assert.ok(first.changed.some((c) => c.file === "admission_rules" && c.to === rulesDigest(rules)));
      assert.ok(first.changed.some((c) => c.file === `policy:${ENVELOPE.ExecuteLocal}`));

      const { identity, turnLease } = turn(sink, { ...w, env }, { category: "Testing", labels: [] });
      const lease = sink.leases().get(turnLease);
      assert.equal(admit(sink, onLease(identity, lease), 0, env).admission.run, true);
      assert.equal(events(w.dbPath, "axis.policy.changed").length, 1, "nothing changed, nothing recorded");

      const yaml = join(policies, "axis-policy-execlocal.yaml");
      const before = first.versions[`policy:${ENVELOPE.ExecuteLocal}`];
      tighten(yaml);
      assert.equal(admit(sink, onLease(identity, lease), 1, env).admission.run, true);
      const second = events(w.dbPath, "axis.policy.changed")[1];
      assert.deepEqual(second.changed, [{ file: `policy:${ENVELOPE.ExecuteLocal}`, from: before, to: digestFile(yaml) }]);
      assert.equal(state(sink, turnLease), LEASE_STATE.ACTIVE);
      assert.equal(sink.leases().get(turnLease).lease_epoch, lease.lease_epoch, "a policy edit is not an authority change");

      // A writer that starts again compares with the versions the ledger last recorded.
      tighten(rules);
      const again = w.restart();
      again.policyVersions = policyTracker(env, { since: again.latestEvent("axis.policy.changed").versions });
      sweepAuthority(again, env);
      const third = events(w.dbPath, "axis.policy.changed")[2];
      assert.deepEqual(third.changed.map((c) => c.file), ["admission_rules"]);
      assert.equal(third.changed[0].to, rulesDigest(rules));
      sweepAuthority(again, env);
      assert.equal(events(w.dbPath, "axis.policy.changed").length, 3);
    }),
  );
});

test("each call's admission names the lease's row, the catalog in force and the admission rules", () => {
  withWriter((w) =>
    withPolicies(({ policies, rules }) => {
      const env = { ...w.env, AXIS_POLICY_DIR: policies, ADMISSION_RULES: rules };
      const sink = w.sink();
      sink.policyVersions = policyTracker(env, { since: {} });
      const { identity, children } = turn(sink, { ...w, env }, { category: "Testing", labels: ["Testing"] });
      const child = sink.leases().get(children.Testing);
      const out = admit(sink, onLease(identity, child), 0, env);
      const [intent] = events(w.dbPath, "axis.toolcall.intent");
      const expected = {
        label: "Testing",
        row: rowDigest(w.loaded, "Testing"),
        catalog: sink.authorityCatalog.current().digest,
        admission_rules: rulesDigest(rules),
      };
      assert.deepEqual(out.admission.policyAdmission.authority, expected);
      assert.deepEqual(intent.admission.authority, expected);
    }),
  );
});

test("a broker refuses a call judged by other admission rules in production and records it otherwise", () => {
  withWriter((w) =>
    withPolicies(({ policies, rules }) => {
      const env = { ...w.env, AXIS_POLICY_DIR: policies, ADMISSION_RULES: rules };
      const sink = w.sink();
      sink.policyVersions = policyTracker(env, { since: {} });
      const { identity, turnLease } = turn(sink, { ...w, env }, { category: "Testing", labels: [] });
      const lease = sink.leases().get(turnLease);
      const mine = rulesDigest(rules);
      const other = `sha256:${"0".repeat(64)}`;
      const call = (seq, rulesDigest) =>
        commitRunAdmit(sink, { identity: onLease(identity, lease), seq, env, argvRedacted: ["bash", "-c", "true"], evidence: [], tools: [QA], rulesDigest });

      sink.rulesAgreement = "record";
      const agreed = call(0, mine);
      assert.equal(agreed.admission.run, true);
      assert.deepEqual(agreed.admission.policyAdmission.authority.rules, { gateway: mine, writer: mine, match: true });
      const recorded = call(1, other);
      assert.equal(recorded.admission.run, true);
      assert.deepEqual(recorded.admission.policyAdmission.authority.rules, { gateway: other, writer: mine, match: false });

      sink.rulesAgreement = "refuse";
      const refused = call(2, other);
      assert.equal(refused.admission.run, false);
      assert.equal(refused.admission.block_reason, BLOCK_REASON.rules_mismatch);
      assert.equal(refused.receipt, null);
      assert.equal(call(3, mine).admission.run, true);
      // A gateway that runs no AMD rules has none to compare.
      assert.equal(call(4, null).admission.policyAdmission.authority.rules, undefined);
    }),
  );
});

test("the helper's redeem takes only the policy the lease is entitled to now, not the one it was minted with", () => {
  withWriter((w) => {
    const policies = mkdtempSync(join(tmpdir(), "authority-epoch-policies-"));
    try {
      const halo = join(defaultCatalogPath(), "../../platforms/halo");
      for (const f of readdirSync(halo).filter((n) => /^(axis-policy-.*|axis-capabilities)\.(yaml|digest)$/.test(n))) {
        copyFileSync(join(halo, f), join(policies, f));
      }
      const env = { ...w.env, AXIS_POLICY_DIR: policies };
      const sink = w.sink();
      const { identity, turnLease } = turn(sink, { ...w, env }, { category: "Testing", labels: [] });
      const lease = sink.leases().get(turnLease);
      assert.equal(lease.envelope, ENVELOPE.ExecuteLocal);
      const receipt = (seq) => admit(sink, onLease(identity, lease), seq, env).receipt.command_id;
      const redeem = (command_id, policy_sha256) =>
        redeemReceipt(sink, { command_id, session: identity.session, lease_id: turnLease, policy_sha256 }, { env });
      const first = receipt(0);
      const late = receipt(1);
      assert.equal(redeem(first, lease.policy_digest).ok, true);
      // The ExecuteLocal policy is changed, and pinned, after the lease was minted.
      const yaml = join(policies, "axis-policy-execlocal.yaml");
      writeFileSync(yaml, `${readFileSync(yaml, "utf8").trimEnd()}\n# tightened\n`);
      writeFileSync(join(policies, "axis-policy-execlocal.digest"), `${digestFile(yaml)}\n`);
      const now = selectPolicyForLease({ envelope: lease.envelope, axis: lease.axis }, env, { write: false }).policyDigest;
      assert.notEqual(now, lease.policy_digest);
      assert.deepEqual([redeem(late, lease.policy_digest).ok, redeem(late, lease.policy_digest).reason], [false, "policy_not_entitled"]);
      assert.equal(redeem(late, selectPolicyForEnvelope(ENVELOPE.ExecuteLocal, env).policyDigest).ok, true);
    } finally {
      rmSync(policies, { recursive: true, force: true });
    }
  });
});
