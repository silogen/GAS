// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Dependencies between the leases of a work: a lease that received another
// lease's work (a staging bring-up, a seed, a carried copy, a sub-agent's
// changes) is refused once that lease is stopped, at admission, at redeem and
// at every broker check, while one that received nothing goes on.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteEventSink } from "../sqlite_events.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { SessionIdentity } from "../identity.js";
import { handleRun } from "../run_handler.js";
import { recordLeaseDependencies, retireLeaseCone, retireTurnCone, stagingAuthority } from "../broker.js";
import { BLOCK_REASON, ADMISSION_DECISION } from "../disposition.js";
import { unseededReason } from "../workspace_seed.js";
import { liveLease, redeemReceipt } from "../../../broker/checks.js";
import { LEASE_END, LEASE_OP, MAX_DEPENDENCIES, asideEndId, authorityRevokeId } from "../../../shared/lease_authority.js";
import { AuthorityFold, DEPENDS_KIND, L4_TYPE, bindAuthorityLog, verifyAuthorityRows } from "../../../shared/authority_log.js";
import { ENVELOPE } from "../../../shared/envelope_policy.js";

async function withSink(fn) {
  const dir = await mkdtemp(join(tmpdir(), "lease-deps-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath });
  try {
    await fn(sink, dbPath, dir);
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

function mint(sink, lease_id, parent_lease_id = null, extra = {}) {
  const r = sink.applyLeaseCommand({
    command_id: `mint:${lease_id}`,
    op: LEASE_OP.mint,
    lease_id,
    parent_lease_id,
    envelope: extra.envelope ?? (parent_lease_id ? ENVELOPE.ExecuteLocal : null),
    egress: extra.egress ?? [],
    ...(extra.succeeds ? { succeeds: extra.succeeds } : {}),
    ...(extra.subagent_depth ? { subagent_depth: extra.subagent_depth } : {}),
  });
  assert.equal(r.ok, true, r.error || r.code);
  return r;
}

// A work-root W and, beside its turn's lease, the siblings of "fix the
// parsing, run the tests and push".
function siblings(sink) {
  mint(sink, "W");
  for (const id of ["TURN", "REM", "TST", "RES"]) mint(sink, id, "W");
}

const depend = (sink, lease_id, ...sources) =>
  recordLeaseDependencies(sink, { lease_id, sources: sources.map((s) => ({ lease_id: s, commits: [`c-${s.toLowerCase()}`] })) });

function identityOf(session, lease_id, campaign = "W") {
  return new SessionIdentity({
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "d",
    AXIS_LEASE_ID: lease_id,
    AXIS_CAMPAIGN_ID: campaign,
    AXIS_PARENT_LEASE_ID: campaign,
    AXIS_NODE_ID: `n-${lease_id}`,
  });
}

async function run(sink, dir, lease_id, { seq = 0, session = `sess-${lease_id}` } = {}) {
  let ran = 0;
  const out = await handleRun({
    command: "echo ok",
    identity: identityOf(session, lease_id),
    seq,
    sink,
    fallback: new JsonlFallbackSink({ filePath: join(dir, `fb-${lease_id}-${seq}.jsonl`) }),
    env: { AUDIT_REQUIRED: "1" },
    exec: async () => {
      ran += 1;
      return { code: 0, stdout: "ok", stderr: "", stderrRaw: "", timedOut: false, durationMs: 1 };
    },
  });
  return { out, ran, session };
}

function dependsRecords(dbPath) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db
      .prepare("SELECT lease_id, payload FROM authority_log WHERE type = ? ORDER BY seq")
      .all(L4_TYPE.admission)
      .map((r) => ({ lease_id: r.lease_id, ...JSON.parse(r.payload) }))
      .filter((p) => p.kind === DEPENDS_KIND);
  } finally {
    db.close();
  }
}

test("a dependency is one lease.depends record in the authority log, once per pair, never on itself or outside the work, and the log still verifies", async () => {
  await withSink(async (sink, dbPath) => {
    siblings(sink);
    mint(sink, "OTHER");
    mint(sink, "X", "OTHER");
    const first = recordLeaseDependencies(sink, { lease_id: "TST", sources: [{ lease_id: "REM", commits: ["c1", "c2"] }, { lease_id: "TST", commits: [] }] });
    assert.deepEqual(first, { ok: true, reason: null, dependency: null, recorded: ["REM"] }, "a lease's own work is not a dependency");
    assert.deepEqual(depend(sink, "TST", "REM").recorded, [], "recording it again changes nothing");
    assert.deepEqual(sink.leases().dependenciesOf("TST"), ["REM"]);
    assert.deepEqual(sink.leases().dependenciesOf("REM"), [], "edges run one way");

    assert.deepEqual(depend(sink, "TST", "X"), { ok: false, reason: "dependency_outside_work", dependency: "X", recorded: [] });
    assert.equal(depend(sink, "TST", "GHOST").reason, "not_found");
    assert.equal(recordLeaseDependencies(sink, { lease_id: "TST", sources: [{ lease_id: "../W" }] }).reason, "invalid_op");
    assert.equal(recordLeaseDependencies(sink, { lease_id: "GHOST", sources: [{ lease_id: "REM" }] }).ok, false);
    assert.deepEqual(sink.leases().dependenciesOf("TST"), ["REM"], "a refused recording records nothing");

    const records = dependsRecords(dbPath);
    assert.equal(records.length, 1);
    assert.deepEqual(
      [records[0].lease_id, records[0].source_lease_id, records[0].campaign_id, records[0].commits],
      ["TST", "REM", "W", ["c1", "c2"]],
    );
    assert.equal(sink.leases().integrityReport().ok, true);
    const db = new Database(dbPath, { readonly: true });
    try {
      assert.equal(verifyAuthorityRows(db.prepare("SELECT * FROM authority_log ORDER BY seq").all()).ok, true);
    } finally {
      db.close();
    }
  });
});

test("a dependency outlives the process that recorded it: it is read back from the log", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lease-deps-reopen-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    siblings(sink);
    assert.equal(depend(sink, "TST", "REM").ok, true);
    sink.close();
    const again = new SqliteEventSink({ dbPath });
    try {
      assert.deepEqual(again.leases().dependenciesOf("TST"), ["REM"]);
      retireLeaseCone(again, "REM");
      assert.equal(liveLease(again, "TST").reason, "dependency_not_active");
    } finally {
      again.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a lease.depends record naming a lease the log does not have, or the lease itself, breaks the log", async () => {
  await withSink(async (sink, dbPath) => {
    siblings(sink);
    for (const [source, broken] of [["GHOST", /dependency of TST on unknown lease GHOST/], ["TST", /dependency of TST on itself/], ["REM", null]]) {
      const db = new Database(dbPath);
      try {
        const log = bindAuthorityLog(db);
        const seq = log.seq();
        db.transaction(() => log.append({ type: L4_TYPE.admission, lease_id: "TST", parent_lease_id: "W", payload: { kind: DEPENDS_KIND, source_lease_id: source } }))();
        const fold = new AuthorityFold().sync(db);
        if (broken) assert.match(fold.broken ?? "", broken, source);
        else assert.deepEqual([fold.broken, fold.dependencies("TST")], [null, ["REM"]]);
        db.prepare("DELETE FROM authority_log WHERE seq > ?").run(seq);
      } finally {
        db.close();
      }
    }
  });
});

test("revoking Remediation refuses Testing, which received its work, at admission and at redeem; Research, which did not, runs", async () => {
  await withSink(async (sink, dbPath, dir) => {
    siblings(sink);
    assert.equal(depend(sink, "TST", "REM").ok, true);
    const before = await run(sink, dir, "TST");
    assert.equal(before.out.ran, true, "before the stop Testing runs");

    retireLeaseCone(sink, "REM");
    assert.deepEqual(
      (({ ok, reason, dependency }) => ({ ok, reason, dependency }))(liveLease(sink, "TST")),
      { ok: false, reason: "dependency_not_active", dependency: "REM" },
    );
    const after = await run(sink, dir, "TST", { seq: 1, session: before.session });
    assert.equal(after.out.ran, false);
    assert.equal(after.ran, 0, "nothing was executed");
    assert.equal(after.out.event.block_reason, BLOCK_REASON.dependency_not_active);
    assert.deepEqual([after.out.event.admission.decision, after.out.event.admission.reason], [ADMISSION_DECISION.refuse, "dependency_not_active"]);
    assert.equal(after.out.event.dependency, "REM", "the ledger's refusal names the lease that was stopped");
    assert.equal(before.out.event.dependency, undefined);
    assert.match(after.out.mcpText, /\[blocked\] dependency not active/);
    assert.match(after.out.mcpText, /\(REM\)/, "the agent is told which lease's stop refused it");

    const redeemed = redeemReceipt(
      sink,
      { command_id: before.out.receipt.command_id, session: before.session, lease_id: "TST", policy_sha256: `sha256:${"0".repeat(64)}` },
      { env: {} },
    );
    assert.deepEqual(redeemed, { ok: false, reason: "dependency_not_active", dependency: "REM" }, "a receipt admitted before the stop does not exec");

    assert.equal(liveLease(sink, "RES").ok, true);
    const research = await run(sink, dir, "RES");
    assert.deepEqual([research.out.ran, research.ran], [true, 1], "a sibling with no dependency on it runs");
    assert.equal(sink.leases().get("TST").state, "ACTIVE", "Testing's own row is not changed");
    assert.ok(dependsRecords(dbPath).every((r) => r.lease_id === "TST"));
  });
});

test("revoking Testing leaves Remediation, whose work Testing received, running", async () => {
  await withSink(async (sink, _dbPath, dir) => {
    siblings(sink);
    assert.equal(depend(sink, "TST", "REM").ok, true);
    retireLeaseCone(sink, "TST");
    assert.equal(liveLease(sink, "REM").ok, true);
    assert.equal((await run(sink, dir, "REM")).out.ran, true);
  });
});

test("dependencies are followed transitively, through the leases above a source, and a cycle ends the walk", async () => {
  await withSink(async (sink) => {
    siblings(sink);
    mint(sink, "SUBREM", "REM");
    assert.equal(depend(sink, "TST", "SUBREM").ok, true);
    assert.equal(depend(sink, "RES", "TST").ok, true);
    assert.equal(depend(sink, "TST", "RES").ok, true, "two leases may each hold the other's work");
    assert.equal(liveLease(sink, "RES").ok, true, "a cycle of live leases stands");
    retireLeaseCone(sink, "REM");
    assert.equal(sink.leases().endedNormally("SUBREM"), true, "SUBREM ended with Remediation");
    assert.deepEqual([liveLease(sink, "TST").reason, liveLease(sink, "TST").dependency], ["dependency_not_active", "REM"], "the lease that was stopped is named");
    assert.equal(liveLease(sink, "RES").reason, "dependency_not_active", "through Testing to Remediation's cone");
    assert.equal(liveLease(sink, "TURN").ok, true);
  });
});

test("work handed on through hundreds of leases that ended normally stands; a late stop of the first still refuses it, and past the limit the refusal blames none", async () => {
  await withSink(async (sink, _dbPath, dir) => {
    mint(sink, "W");
    mint(sink, "T0", "W");
    // Edges written straight to the log's writer: a check at each of the thousand steps is not what is tested.
    const chain = (from, to) => sink.runInWriteTx(() => {
      for (let i = from; i <= to; i += 1) assert.equal(sink.leases().recordDependencyNested(`T${i}`, `T${i - 1}`).ok, true);
      return true;
    });
    for (let i = 1; i <= MAX_DEPENDENCIES + 1; i += 1) mint(sink, `T${i}`, "W");
    chain(1, MAX_DEPENDENCIES + 1);
    for (let i = 0; i < MAX_DEPENDENCIES; i += 1) retireTurnCone(sink, `T${i}`);
    const last = `T${MAX_DEPENDENCIES}`;
    const over = `T${MAX_DEPENDENCIES + 1}`;
    assert.equal(liveLease(sink, last).ok, true, `${MAX_DEPENDENCIES} leases back, all ended normally`);
    assert.deepEqual([liveLease(sink, over).reason, liveLease(sink, over).dependency ?? null], ["dependency_limit", null]);
    const { out, ran } = await run(sink, dir, over);
    assert.deepEqual([ran, out.event.block_reason, out.event.dependency], [0, "dependency_limit", undefined]);
    assert.match(out.mcpText, /dependency limit.*no lease was found stopped.*AXIS_NEW_WORK/s);
    mint(sink, "NEXT", "W");
    const handed = depend(sink, "NEXT", over);
    assert.deepEqual([handed.ok, handed.reason, sink.leases().dependenciesOf("NEXT")], [false, "dependency_limit", []]);
    assert.match(unseededReason({ refused: "dependency_not_recorded", sync_error: handed.reason }), /links more than 1024 leases.*AXIS_NEW_WORK/);

    retireLeaseCone(sink, "T0");
    assert.deepEqual([liveLease(sink, last).reason, liveLease(sink, last).dependency], ["dependency_not_active", "T0"]);
  });
});

test("a source that ended as work ends leaves its dependents; a stop, before or after that end, refuses them", async () => {
  await withSink(async (sink) => {
    mint(sink, "W");
    mint(sink, "TURN", "W");
    const cases = [];
    const dependent = (source) => {
      const id = `D-${source}`;
      mint(sink, id, "W");
      assert.equal(depend(sink, id, source).ok, true);
      return id;
    };
    const expect = (source, ok, why) => cases.push({ source, id: dependent(source), ok, why });

    mint(sink, "TE", "W");
    expect("TE", true, "ended with its turn");
    mint(sink, "TO", "W");
    expect("TO", true, "ended because its turn was simply over");
    mint(sink, "TX", "W");
    expect("TX", false, "a stop after its turn was over");
    mint(sink, "TW", "W");
    expect("TW", false, "another lease's turn being over ends nothing of this one normally");
    mint(sink, "AT", "W");
    mint(sink, "AC", "AT");
    expect("AC", true, "under a turn's lease set aside for a later turn");
    mint(sink, "AN", "W");
    expect("AN", false, "an aside end naming a lease that is not above it");
    mint(sink, "AU", "W");
    expect("AU", true, "revoked because the catalog no longer grants it");
    mint(sink, "RP", "W");
    expect("RP", true, "replaced by a lease minted to succeed it");
    mint(sink, "RX", "W");
    expect("RX", false, "a replacement no lease succeeds");
    mint(sink, "SA", "TURN", { subagent_depth: 1 });
    expect("SA", true, "a sub-agent that answered");
    mint(sink, "NS", "W");
    expect("NS", false, "a sub-agent's end on a lease that is not a sub-agent's");
    mint(sink, "ST", "W");
    expect("ST", false, "an explicit stop");
    mint(sink, "TS", "W");
    expect("TS", false, "a security stop after the end of its turn");
    mint(sink, "AS", "W");
    expect("AS", false, "a stop after an authority revoke");
    mint(sink, "OP", "W");
    expect("OP", false, "an operator's revoke under its own command id");
    mint(sink, "WD", "W");
    expect("WD", true, "withdrawn: nothing in force grants it, and nothing was admitted in its place");
    mint(sink, "AR", "W");
    expect("AR", true, "revoked for authority, then replaced by its successor");
    mint(sink, "AW", "W");
    expect("AW", true, "revoked for authority, then withdrawn");
    mint(sink, "WS", "W");
    expect("WS", false, "a stop after it was withdrawn");

    retireTurnCone(sink, "TE");
    for (const [id, of] of [["TO", "TO"], ["TX", "TX"], ["TW", "TE"]]) {
      sink.applyLeaseCommand({ command_id: `turn-over:${of}`, op: LEASE_OP.revoke, lease_id: id });
    }
    retireLeaseCone(sink, "TX");
    sink.applyLeaseCommand({ command_id: asideEndId("AT", "AC"), op: LEASE_OP.revoke, lease_id: "AC" });
    sink.applyLeaseCommand({ command_id: asideEndId("AT", "AN"), op: LEASE_OP.revoke, lease_id: "AN" });
    sink.applyLeaseCommand({ command_id: authorityRevokeId("AU"), op: LEASE_OP.revoke, lease_id: "AU" });
    mint(sink, "RP2", "W", { succeeds: "RP" });
    retireLeaseCone(sink, "RP", { end: LEASE_END.replaced });
    retireLeaseCone(sink, "RX", { end: LEASE_END.replaced });
    retireLeaseCone(sink, "SA", { end: LEASE_END.subagent });
    retireLeaseCone(sink, "NS", { end: LEASE_END.subagent });
    retireLeaseCone(sink, "ST");
    retireTurnCone(sink, "TS");
    retireLeaseCone(sink, "TS");
    sink.applyLeaseCommand({ command_id: authorityRevokeId("AS"), op: LEASE_OP.revoke, lease_id: "AS" });
    retireLeaseCone(sink, "AS");
    sink.applyLeaseCommand({ command_id: "operator-stop:OP", op: LEASE_OP.revoke, lease_id: "OP" });
    retireLeaseCone(sink, "WD", { end: LEASE_END.withdrawn });
    sink.applyLeaseCommand({ command_id: authorityRevokeId("AR"), op: LEASE_OP.revoke, lease_id: "AR" });
    mint(sink, "AR2", "W", { succeeds: "AR" });
    retireLeaseCone(sink, "AR", { end: LEASE_END.replaced });
    sink.applyLeaseCommand({ command_id: authorityRevokeId("AW"), op: LEASE_OP.revoke, lease_id: "AW" });
    retireLeaseCone(sink, "AW", { end: LEASE_END.withdrawn });
    retireLeaseCone(sink, "WS", { end: LEASE_END.withdrawn });
    retireLeaseCone(sink, "WS");

    for (const c of cases) {
      const live = liveLease(sink, c.id);
      assert.equal(live.ok, c.ok, `${c.source}: ${c.why}`);
      if (!c.ok) assert.deepEqual([live.reason, live.dependency], ["dependency_not_active", c.source], c.why);
      assert.equal(sink.leases().endedNormally(c.source), c.ok, `endedNormally(${c.source}): ${c.why}`);
    }
  });
});

test("a sub-agent's normal end survives the end of its turn, which retires its whole cone, but not a stop of it while the turn is live", async () => {
  await withSink(async (sink) => {
    mint(sink, "W");
    mint(sink, "T1", "W");
    mint(sink, "S1", "T1", { subagent_depth: 1 });
    mint(sink, "S2", "T1", { subagent_depth: 1 });
    mint(sink, "NEXT", "W");
    assert.equal(depend(sink, "T1", "S1", "S2").ok, true);
    retireLeaseCone(sink, "S1", { end: LEASE_END.subagent });
    retireLeaseCone(sink, "S2", { end: LEASE_END.subagent });
    retireLeaseCone(sink, "S2");
    assert.deepEqual([liveLease(sink, "T1").reason, liveLease(sink, "T1").dependency], ["dependency_not_active", "S2"], "a stop of the answered sub-agent while its turn is live");

    await withSink(async (fresh) => {
      mint(fresh, "W");
      mint(fresh, "T1", "W");
      mint(fresh, "S1", "T1", { subagent_depth: 1 });
      mint(fresh, "NEXT", "W");
      assert.equal(depend(fresh, "T1", "S1").ok, true);
      retireLeaseCone(fresh, "S1", { end: LEASE_END.subagent });
      retireTurnCone(fresh, "T1");
      assert.equal(fresh.leases().endedNormally("S1"), true, "the turn's end retired it again, as part of its cone");
      assert.equal(depend(fresh, "NEXT", "T1").ok, true, "the next turn receives the turn's work, sub-agent's changes included");
      assert.equal(liveLease(fresh, "NEXT").ok, true);
      retireLeaseCone(fresh, "S1");
      assert.equal(fresh.leases().endedNormally("S1"), false, "a stop of it after its turn ended is a command of its own");
      assert.deepEqual([liveLease(fresh, "NEXT").reason, liveLease(fresh, "NEXT").dependency], ["dependency_not_active", "S1"]);
    });
  });
});

test("a lease ended with the lease above it stands while that one ended as work ends; a stop of either refuses, naming the one stopped", async () => {
  await withSink(async (sink) => {
    mint(sink, "W");
    for (const id of ["T1", "T2", "D1", "D2", "D3"]) mint(sink, id, "W");
    mint(sink, "C1", "T1");
    mint(sink, "C2", "T2");
    for (const [d, c] of [["D1", "C1"], ["D2", "C2"]]) assert.equal(depend(sink, d, c).ok, true);
    assert.equal(depend(sink, "D3", "C1").ok, true);
    retireTurnCone(sink, "T1");
    retireLeaseCone(sink, "T2");
    assert.equal(sink.leases().endedNormally("C1"), true, "it ended with its turn");
    assert.equal(liveLease(sink, "D1").ok, true);
    assert.deepEqual([liveLease(sink, "D2").reason, liveLease(sink, "D2").dependency], ["dependency_not_active", "T2"], "its parent was stopped");
    retireLeaseCone(sink, "C1");
    assert.equal(sink.leases().endedNormally("C1"), false, "a stop after it ended with its turn is a command of its own");
    for (const d of ["D1", "D3"]) assert.deepEqual([liveLease(sink, d).reason, liveLease(sink, d).dependency], ["dependency_not_active", "C1"], d);
  });
});

test("a source already stopped refuses the lease that would receive its work, and records nothing", async () => {
  await withSink(async (sink, dbPath) => {
    siblings(sink);
    retireLeaseCone(sink, "REM");
    assert.deepEqual(depend(sink, "TST", "REM"), { ok: false, reason: "dependency_not_active", dependency: "REM", recorded: [] });
    assert.deepEqual(sink.leases().dependenciesOf("TST"), []);
    assert.equal(dependsRecords(dbPath).length, 0);
    assert.equal(liveLease(sink, "TST").ok, true, "a lease that received nothing goes on");
    retireLeaseCone(sink, "RES");
    assert.equal(depend(sink, "RES", "TST").reason, "lease_not_active", "nor does a lease that is not live receive anything");
  });
});

test("staging recovery: the work of a source that ended with its turn is refused once a lease it depends on is stopped", async () => {
  await withSink(async (sink) => {
    const dev = { label: "Development", project: "publish", envelope: "ExecuteLocal", approver: "self" };
    const catalog = { schema_version: 3, rows: [dev] };
    sink.authorityCatalog = { current: () => ({ catalog }) };
    mint(sink, "W");
    const { stampText, rowDigest } = await import("../../../shared/authority_epoch.js");
    for (const id of ["D", "REM"]) {
      assert.equal(sink.applyLeaseCommand({
        command_id: `mint:${id}`, op: LEASE_OP.mint, lease_id: id, parent_lease_id: "W", envelope: ENVELOPE.ExecuteLocal,
        egress: [], authority_epoch: stampText({ kind: "turn", label: dev.label, row: rowDigest(catalog, dev.label) }),
      }).ok, true);
    }
    assert.equal(depend(sink, "D", "REM").ok, true);
    retireTurnCone(sink, "D");
    const check = () => stagingAuthority(sink, { work: "W", sources: [{ lease_id: "D", row: dev.label }], writers: ["D"], rows: [dev.label] });
    assert.equal(check().ok, true, "a turn's work may be recovered after its turn");
    retireLeaseCone(sink, "REM");
    assert.equal(check().not_live, "source", "not once what it was built on was stopped");
  });
});

const githubDest = [{ audience: "github", scopes: ["repo.push"], repo: "git://example/dest.git", remote: "origin", ref: "main" }];

function publishEnv(dir) {
  return {
    GITHUB_PAT: "super-secret-pat",
    GATEWAY_PUBLISH_REPO: "git://example/dest.git",
    GATEWAY_PUBLISH_REMOTE: "origin",
    GATEWAY_PUBLISH_REF: "main",
    GATEWAY_PUBLISH_WORKDIR: join(dir, "publish-repo"),
  };
}

// Testing exports MARKER, the publisher pushes it. `dependent` received
// Remediation's work; `end` ends Remediation before the push.
async function pushAfter(dir, { dependent, end }) {
  const stateRoot = join(dir, "state");
  const dbPath = join(dir, "audit.db");
  await mkdir(dir, { recursive: true });
  const sink = new SqliteEventSink({ dbPath });
  let forwarded = 0;
  try {
    mint(sink, "W");
    mint(sink, "REM", "W");
    mint(sink, "TST", "W");
    mint(sink, "PUB", "W", { envelope: ENVELOPE.WriteCapable, egress: githubDest });
    assert.equal(depend(sink, dependent, "REM").ok, true);
    await mkdir(join(stateRoot, "TST"), { recursive: true });
    await writeFile(join(stateRoot, "TST", "MARKER"), "built on remediation\n");
    const exported = await handleRun({
      command: "export ./MARKER",
      identity: identityOf("sess-exp", "TST"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-exp.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      syncLease: async () => ({ ok: true }),
      exec: async () => {
        throw new Error("AXIS must not run");
      },
    });
    assert.equal(exported.ran, true);
    end(sink);
    const out = await handleRun({
      command: "git push origin main",
      identity: identityOf("sess-pub", "PUB"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-pub.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: async () => {
        throw new Error("AXIS must not run");
      },
      destFetch: async () => ({ code: 1, stdout: "", stderr: "fatal: couldn't find remote ref refs/heads/main", stdoutRaw: "", stderrRaw: "fatal: couldn't find remote ref refs/heads/main" }),
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" };
      },
    });
    const grants = new Database(dbPath, { readonly: true });
    try {
      const refused = grants
        .prepare("SELECT data FROM events WHERE event = 'axis.publish_grant'")
        .all()
        .map((r) => JSON.parse(r.data));
      return { out, forwarded, grantRows: grants.prepare("SELECT COUNT(*) AS n FROM publish_grants").get().n, refused };
    } finally {
      grants.close();
    }
  } finally {
    sink.close();
  }
}

for (const dependent of ["PUB", "TST"]) {
  test(`a push is refused before the remote when ${dependent === "PUB" ? "the publisher" : "the export's writer"} received a stopped lease's work, and goes out when that lease ended with its turn`, async () => {
    const dir = await mkdtemp(join(tmpdir(), "lease-deps-push-"));
    try {
      const stopped = await pushAfter(join(dir, "stopped"), { dependent, end: (sink) => retireLeaseCone(sink, "REM") });
      assert.equal(stopped.out.ran, false);
      assert.equal(stopped.forwarded, 0, "nothing reached the remote");
      assert.equal(stopped.grantRows, 0, "no push grant");
      assert.equal(stopped.out.event.block_reason, BLOCK_REASON.dependency_not_active);
      if (dependent === "TST") {
        assert.deepEqual(stopped.refused.map((e) => [e.admission.reason, e.dependency]), [["dependency_not_active", "REM"]], "the refused grant names the stopped lease");
      }
      const ended = await pushAfter(join(dir, "ended"), { dependent, end: (sink) => retireTurnCone(sink, "REM") });
      assert.equal(ended.out.ran, true);
      assert.equal(ended.forwarded, 1);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
}
