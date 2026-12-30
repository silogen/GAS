// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A turn's lease lasts as long as its authority (GAS_TURN_LEASE=authority,
// the default): a new turn that asks for exactly what the current turn's
// lease was minted under keeps that lease and its catalog children, recorded
// as axis.turn_lease_kept, so what the work built in the lease stays. A turn
// that asks for more or for less, a session tainted since, a catalog edited
// since, or a lease that no longer lives ends the turn as before.
// GAS_TURN_LEASE=turn mints one per turn. With staging, the lease of a turn
// that ended waits aside for a later turn that asks for its authority again.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { retireLeaseCone } from "./tool_plane/broker.js";
import { readHead } from "./tool_plane/workspace_seed.js";
import { fileExec } from "./delegate_testing.js";
import { defaultCatalogPath } from "../shared/catalog.js";

const INVESTIGATE = "investigate and read the logs to inspect the bug";
const INVESTIGATE_AGAIN = "investigate the bug again and read more of the logs";
const TEST = "run the tests and check the build";
const TEST_AGAIN = "run the tests again and check the build once more";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

async function fakeUpstream() {
  const srv = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        id: "msg_t", type: "message", role: "assistant", model: "t",
        content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn", usage: { input_tokens: 3, output_tokens: 1 },
      }));
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return { srv, url: `http://127.0.0.1:${srv.address().port}` };
}

async function withGateway(extra, fn, exec = okExec) {
  const dir = await mkdtemp(join(tmpdir(), "turn-lease-"));
  const upstream = await fakeUpstream();
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "turn-lease",
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_USER: "alice",
    GAS_SELECTOR: "keyword",
    LEMON_UPSTREAM: upstream.url,
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    ...extra,
  };
  const gw = createUnifiedGateway({ env, exec });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const port = gw.httpServer.address().port;
  const turn = async (content) => {
    const res = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "t", max_tokens: 8, messages: [{ role: "user", content }] }),
    });
    assert.equal(res.status, 200);
    await res.text();
    return gw.identity.turnLeaseId;
  };
  const rows = (event) => {
    const d = new Database(join(dir, "audit.db"), { readonly: true });
    try {
      return d.prepare("SELECT lease_id, data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => ({ lease_id: r.lease_id, data: JSON.parse(r.data) }));
    } finally {
      d.close();
    }
  };
  const state = (id) => gw.sink.leases().get(id)?.state ?? null;
  const children = () => (gw.identity.catalogAdmit?.authorities ?? []).filter((a) => a?.mint).map((a) => a.lease_id);
  const head = () => readHead(join(dir, "state"), gw.identity.presentedLeaseId || gw.identity.lineage.campaign_id);
  let closed = false;
  // Ends the session; `stored` then reads a lease's state from the ledger file.
  const close = async () => {
    closed = true;
    await gw.close();
  };
  const stored = (id) => {
    const d = new Database(join(dir, "audit.db"), { readonly: true });
    try {
      return d.prepare("SELECT state FROM leases WHERE lease_id = ?").get(id)?.state ?? null;
    } finally {
      d.close();
    }
  };
  try {
    await fn({ gw, turn, rows, state, children, close, stored, head });
  } finally {
    if (!closed) await gw.close();
    await new Promise((r) => gw.httpServer.close(r));
    await new Promise((r) => upstream.srv.close(r));
    await rm(dir, { recursive: true, force: true });
  }
}

const classified = (rows) => rows("llm.turn_classified").map((r) => [r.data.classification?.envelope ?? r.data.envelope, r.data.classification?.category ?? r.data.category]);

test("a turn that asks for the same authority keeps the lease, and says so in the ledger", async () => {
  await withGateway({}, async ({ gw, turn, rows, state, children }) => {
    const first = await turn(TEST);
    const firstTurn = gw.getTurn();
    const kids = children();
    assert.deepEqual(kids, [first], "the turn's own row is its lease");
    const second = await turn(TEST_AGAIN);
    const [a, b] = classified(rows);
    assert.deepEqual(a, b, "both prompts classify the same");
    assert.equal(second, first, "the second turn runs on the first turn's lease");
    assert.equal(state(first), "ACTIVE");
    assert.deepEqual(children(), kids, "and on its catalog children");
    for (const id of kids) assert.equal(state(id), "ACTIVE");
    assert.equal(rows("axis.turn_end").length, 0, "no turn ended");
    const kept = rows("axis.turn_lease_kept");
    assert.equal(kept.length, 1);
    assert.equal(kept[0].lease_id, first);
    assert.deepEqual(kept[0].data.kept, {
      turn: gw.getTurn(),
      from_turn: firstTurn,
      lease_id: first,
      envelope: gw.sink.leases().get(first).envelope,
      category: kept[0].data.kept.category,
      catalog: [],
    });
    assert.notEqual(kept[0].data.kept.turn, firstTurn);
  });
});

test("a turn that asks for less ends the turn and mints a narrower lease", async () => {
  await withGateway({ GAS_LEASE_ASIDE_S: "0" }, async ({ gw, turn, rows, state }) => {
    const first = await turn(TEST);
    const second = await turn(INVESTIGATE);
    assert.equal(gw.sink.leases().endedWithTurn(first, { over: true }), true, "the turn is over: a confirmed mail outlives it");
    const [a, b] = classified(rows);
    assert.notDeepEqual(a, b, "the prompts classify differently");
    assert.notEqual(second, first);
    assert.equal(state(first), "DRAINING");
    assert.equal(rows("axis.turn_end").length, 1);
    assert.equal(rows("axis.turn_lease_kept").length, 0);
  });
});

test("a session tainted since the lease was minted ends the turn, even when it asks for the same", async () => {
  await withGateway({}, async ({ gw, turn, rows, state }) => {
    const first = await turn(INVESTIGATE);
    gw.identity.taint = {
      taint_id: "t1", generation: 1, since_turn: gw.getTurn(), reasons: ["outside_source"], tools: new Set(["web"]),
      rule_ids: new Set(), digests: ["d1"], evidence: [], cleared: null,
    };
    const second = await turn(INVESTIGATE_AGAIN);
    assert.equal(rows("llm.turn_classified").length, 2, "a second turn");
    const [a, b] = classified(rows);
    assert.deepEqual(a, b, "both prompts classify the same");
    assert.notEqual(second, first);
    assert.equal(state(first), "DRAINING");
    assert.equal(rows("axis.turn_lease_kept").length, 0);
  });
});

test("a catalog edited since the lease was minted ends the turn, even when the prompt asks for the same", async () => {
  const dir = await mkdtemp(join(tmpdir(), "turn-lease-catalog-"));
  const catalog = join(dir, "deskside.catalog.json");
  await copyFile(defaultCatalogPath(), catalog);
  try {
    await withGateway({ AXIS_CATALOG: catalog }, async ({ gw, turn, rows, state }) => {
      const first = await turn(TEST);
      const minted = (gw.identity.catalogAdmit?.authorities ?? []).find((a) => a?.mint);
      assert.ok(minted, "the turn minted a catalog child");
      // role_id must equal the row's position.
      const raw = JSON.parse(await readFile(catalog, "utf8"));
      raw.rows = raw.rows.filter((r) => r.label !== minted.label).map((r, i) => ({ ...r, role_id: i }));
      await writeFile(catalog, JSON.stringify(raw, null, 2));
      const second = await turn(TEST_AGAIN);
      assert.equal(rows("llm.turn_classified").length, 2, "a second turn");
      assert.notEqual(second, first);
      assert.equal(state(first), "DRAINING");
      assert.equal(rows("axis.turn_end").length, 1);
      assert.equal(rows("axis.turn_lease_kept").length, 0);
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a lease that no longer lives is not kept", async () => {
  await withGateway({}, async ({ gw, turn, rows }) => {
    const first = await turn(INVESTIGATE);
    retireLeaseCone(gw.sink, first);
    const second = await turn(INVESTIGATE_AGAIN);
    assert.equal(rows("llm.turn_classified").length, 2, "a second turn");
    assert.notEqual(second, first);
    assert.equal(rows("axis.turn_lease_kept").length, 0);
  });
});

test("after a failed classification nothing is kept", async () => {
  // Staging needs a catalog, so without one only a gateway without staging starts and classifies.
  await withGateway({ AXIS_CATALOG: join(tmpdir(), "turn-lease-missing.catalog.json"), GAS_TURN_STAGING: "off" }, async ({ turn, rows }) => {
    const first = await turn(INVESTIGATE);
    const second = await turn(INVESTIGATE_AGAIN);
    assert.deepEqual(rows("llm.turn_classified").map((r) => r.data.classification?.source ?? r.data.source), ["fail_closed", "fail_closed"]);
    assert.notEqual(second, first);
    assert.equal(rows("axis.turn_lease_kept").length, 0);
  });
});

// Investigation leads, so the turn lease is ReadOnly, and Testing is its
// ExecuteLocal sibling; without Testing, the turn asks for the same lease.
const BOTH = { Investigation: { noul: 0.98 }, Testing: { noul: 0.91 }, Remediation: { noul: 0.1 }, Research: { noul: 0.1 } };
const LEAD_ONLY = { ...BOTH, Testing: { noul: 0.1 } };
const TESTING_LEADS = { ...BOTH, Investigation: { noul: 0.1 }, Testing: { noul: 0.98 } };

async function withReplay(extra, fn, exec = okExec) {
  const dir = await mkdtemp(join(tmpdir(), "turn-lease-rows-"));
  const path = join(dir, "turn.jev.json");
  const ask = (questions) => writeFile(path, JSON.stringify({ replay: true, threshold: 0.7, questions }));
  await ask(BOTH);
  try {
    await withGateway({ GAS_SELECTOR: "", AXIS_JEV_REPLAY: path, ...extra }, (t) => fn({ ...t, ask }), exec);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

const rowOf = (gw, label) => (gw.identity.catalogAdmit?.authorities ?? []).find((a) => a?.mint && a.label === label) ?? null;

test("the turn's own row is the turn lease, and the other rows are its siblings under the same parent", async () => {
  await withReplay({}, async ({ gw, turn, rows }) => {
    const lease = await turn("investigate the bug and run the tests");
    const inv = rowOf(gw, "Investigation");
    const testing = rowOf(gw, "Testing");
    assert.equal(inv.turn_row, true);
    assert.equal(inv.lease_id, lease);
    const own = gw.sink.leases().get(lease);
    const sib = gw.sink.leases().get(testing.lease_id);
    assert.equal(own.envelope, "ReadOnly");
    assert.equal(sib.envelope, "ExecuteLocal", "a sibling has its own row's envelope, not the turn's");
    assert.equal(sib.parent_lease_id, own.parent_lease_id);
    const [admit] = rows("axis.catalog.admit");
    assert.equal(admit.data.turn_lease_id, lease);
    assert.equal(admit.data.parent_lease_id, own.parent_lease_id);
    assert.deepEqual(admit.data.held.map((h) => h.label), [], "nothing here waits for approval");
    assert.equal(admit.data.authorities.find((a) => a.label === "Investigation").turn_row, true);
  });
});

test("a later turn that asks for a sibling's row with the same grant keeps that sibling", async () => {
  await withReplay({}, async ({ gw, turn, rows, state }) => {
    const first = await turn("investigate the bug and run the tests");
    const testing = rowOf(gw, "Testing").lease_id;
    const firstTurn = gw.getTurn();
    assert.equal(await turn("investigate it again and rerun the tests"), first);
    assert.equal(rowOf(gw, "Testing").lease_id, testing);
    assert.equal(rowOf(gw, "Testing").kept_from, firstTurn);
    assert.equal(state(testing), "ACTIVE");
    const [kept] = rows("axis.turn_lease_kept");
    assert.deepEqual(kept.data.kept.catalog, [testing]);
    assert.equal(kept.data.kept.aside, undefined);
  });
});

test("a sibling the next turn does not ask for is set aside, out of reach, and taken back by a later turn that asks for it", async () => {
  await withReplay({}, async ({ gw, turn, rows, state, ask }) => {
    const first = await turn("investigate the bug and run the tests");
    const testing = rowOf(gw, "Testing").lease_id;
    await ask(LEAD_ONLY);
    assert.equal(await turn("just read the logs"), first, "the turn's own row asks for the same: its lease is kept");
    assert.equal(rowOf(gw, "Testing"), null, "a set-aside sibling is not the turn's");
    assert.equal(state(testing), "ACTIVE");
    const blocked = await gw.runTool("echo nope", undefined, null, undefined, testing);
    assert.equal(blocked.ran, false, "no call reaches a set-aside sibling");
    assert.deepEqual(rows("axis.turn_lease_kept")[0].data.kept.aside, [testing]);
    await ask(BOTH);
    await turn("now run the tests again");
    assert.equal(rowOf(gw, "Testing").lease_id, testing, "taken back");
    const ran = await gw.runTool("echo ok", undefined, null, undefined, testing);
    assert.equal(ran.ran, true);
  });
});

test("a turn that ends sets its unused siblings aside, and names them in axis.turn_end", async () => {
  await withReplay({}, async ({ gw, turn, rows, state, ask }) => {
    const first = await turn("investigate the bug and run the tests");
    const testing = rowOf(gw, "Testing").lease_id;
    await ask(TESTING_LEADS);
    const second = await turn("run the tests");
    assert.notEqual(second, first);
    assert.equal(state(first), "ACTIVE", "the turn's own lease waits aside too");
    assert.equal(state(testing), "ACTIVE", "its own row is now the turn lease; the old sibling waits aside");
    assert.equal(rowOf(gw, "Testing").lease_id, second);
    const [end] = rows("axis.turn_end");
    assert.deepEqual([end.data.turn_end.aside, end.data.turn_end.revoked], [[first, testing], []]);
  });
});

test("a set-aside sibling ends when GAS_LEASE_ASIDE_S passes", async () => {
  // Long enough that a loaded machine still sees the sibling set aside, not yet ended.
  await withReplay({ GAS_LEASE_ASIDE_S: "1" }, async ({ gw, turn, state, ask }) => {
    await turn("investigate the bug and run the tests");
    const testing = rowOf(gw, "Testing").lease_id;
    await ask(LEAD_ONLY);
    await turn("just read the logs");
    assert.equal(state(testing), "ACTIVE");
    await new Promise((r) => setTimeout(r, 1500));
    assert.equal(state(testing), "DRAINING");
    await ask(BOTH);
    await turn("now run the tests again");
    assert.notEqual(rowOf(gw, "Testing").lease_id, testing, "an ended sibling is minted again");
  });
});

for (const [name, extra] of [["GAS_LEASE_ASIDE_S=0", { GAS_LEASE_ASIDE_S: "0" }], ["GAS_TURN_LEASE=turn", { GAS_TURN_LEASE: "turn" }]]) {
  test(`${name}: an unused sibling ends with its turn`, async () => {
    await withReplay(extra, async ({ gw, turn, state, ask, rows }) => {
      await turn("investigate the bug and run the tests");
      const testing = rowOf(gw, "Testing").lease_id;
      await ask(LEAD_ONLY);
      await turn("just read the logs");
      assert.equal(state(testing), "DRAINING");
      const end = rows("axis.turn_end")[0];
      if (end) assert.equal(end.data.turn_end.aside, undefined);
    });
  });
}

test("a sibling minted with a different grant is not taken back", async () => {
  await withReplay({}, async ({ gw, turn, state, ask }) => {
    await turn("investigate the bug and run the tests");
    const testing = rowOf(gw, "Testing").lease_id;
    await ask(LEAD_ONLY);
    await turn("just read the logs");
    gw.identity.taint = {
      taint_id: "t1", generation: 1, since_turn: gw.getTurn(), reasons: ["outside_source"], tools: new Set(["web"]),
      rule_ids: new Set(), digests: ["d1"], evidence: [], cleared: null,
    };
    await ask(BOTH);
    await turn("now run the tests again");
    assert.notEqual(rowOf(gw, "Testing")?.lease_id ?? null, testing, "the taint changed what the row would be granted");
    assert.equal(state(testing), "ACTIVE", "it waits aside for its own window");
  });
});

const INV_ONLY = LEAD_ONLY;
const TEST_ONLY = { ...BOTH, Investigation: { noul: 0.1 } };
const REM_ONLY = { ...LEAD_ONLY, Investigation: { noul: 0.1 }, Remediation: { noul: 0.98 } };

test("a turn that asks for an earlier turn's authority again takes its lease back", async () => {
  await withReplay({}, async ({ gw, turn, rows, state, ask }) => {
    const ids = [];
    for (const [q, words] of [[INV_ONLY, "read it"], [TEST_ONLY, "test it"], [INV_ONLY, "read it again"], [TEST_ONLY, "test it again"]]) {
      await ask(q);
      ids.push(await turn(words));
      const own = await gw.runTool("ls");
      assert.deepEqual([own.ran, own.event.lease_id], [true, ids.at(-1)]);
      const other = ids.find((id) => id !== ids.at(-1));
      if (!other) continue;
      assert.equal(state(other), "ACTIVE");
      const late = await gw.runTool("echo nope", undefined, null, undefined, other);
      assert.equal(late.ran, false, "no call reaches the lease set aside");
    }
    const [inv, testing] = ids;
    assert.deepEqual(ids, [inv, testing, inv, testing]);
    assert.notEqual(inv, testing);
    assert.equal(gw.sink.leases().get(inv).envelope, "ReadOnly");
    assert.equal(gw.identity.lineage.envelope, "ExecuteLocal", "the turn acts under the lease it took back, not the one before it");
    assert.deepEqual(rows("axis.turn_end").map((r) => [r.data.turn_end.lease_id, r.data.turn_end.revoked, r.data.turn_end.aside]), [[inv, [], [inv]], [testing, [], [testing]], [inv, [], [inv]]]);
    const kept = rows("axis.turn_lease_kept").map((r) => [r.lease_id, r.data.kept.lease_id, r.data.kept.turn - r.data.kept.from_turn]);
    assert.deepEqual(kept, [[inv, inv, 2], [testing, testing, 2]]);
  });
});

async function withRemediation(fn) {
  const dir = await mkdtemp(join(tmpdir(), "turn-lease-allow-"));
  const catalog = join(dir, "deskside.catalog.json");
  const raw = JSON.parse(await readFile(defaultCatalogPath(), "utf8"));
  for (const r of raw.rows) if (r.label === "Remediation") r.approval = "allow";
  await writeFile(catalog, JSON.stringify(raw));
  try {
    await withReplay({ AXIS_CATALOG: catalog, GATEWAY_APPROVER: "ops" }, (t) => fn({ ...t, catalog }), fileExec);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("a lease taken back holds what the turns in between committed, and a stop of the lease that wrote it refuses it", async () => {
  await withRemediation(async ({ gw, turn, ask }) => {
    await ask(REM_ONLY);
    const rem = await turn("fix it");
    await gw.runTool("write app.py one");
    await ask(TEST_ONLY);
    const testing = await turn("test it");
    assert.match((await gw.runTool("cat app.py")).mcpText, /one/);
    await ask(REM_ONLY);
    assert.equal(await turn("fix it more"), rem);
    await gw.runTool("write app.py two");
    await ask(TEST_ONLY);
    assert.equal(await turn("test it again"), testing);
    assert.match((await gw.runTool("cat app.py")).mcpText, /two/, "its old copy was brought up to date before the call");
    assert.deepEqual(gw.sink.leases().dependenciesOf(testing), [rem], "two leases, one link, however often the work switches");
    retireLeaseCone(gw.sink, rem);
    const refused = await gw.runTool("cat app.py");
    assert.deepEqual([refused.ran, refused.event.block_reason, refused.event.dependency], [false, "dependency_not_active", rem]);
  });
});

test("a set-aside turn lease that was stopped, whose row changed, or whose window passed is not taken back", async () => {
  const again = async ({ turn, ask }, between) => {
    await ask(TEST_ONLY);
    const first = await turn("test it");
    await ask(INV_ONLY);
    await turn("read it");
    await between(first);
    await ask(TEST_ONLY);
    return [first, await turn("test it again")];
  };
  await withReplay({}, async (t) => {
    const [first, second] = await again(t, (id) => retireLeaseCone(t.gw.sink, id));
    assert.notEqual(second, first, "stopped");
  });
  await withRemediation(async (t) => {
    const [first, second] = await again(t, async () => {
      const raw = JSON.parse(await readFile(t.catalog, "utf8"));
      raw.rows.find((r) => r.label === "Testing").envelope = "ReadOnly";
      await writeFile(t.catalog, JSON.stringify(raw));
    });
    assert.notEqual(second, first, "its row was narrowed");
    assert.equal(t.state(first), "DRAINING");
  });
  await withReplay({ GAS_LEASE_ASIDE_S: "1" }, async (t) => {
    const [first, second] = await again(t, async (id) => {
      assert.equal(t.state(id), "ACTIVE");
      await new Promise((r) => setTimeout(r, 1500));
      assert.equal(t.state(id), "DRAINING");
    });
    assert.notEqual(second, first, "ended by its timer");
    assert.equal((await t.gw.runTool("ls")).ran, true);
  });
});

for (const [name, extra] of [["GAS_LEASE_ASIDE_S=0", { GAS_LEASE_ASIDE_S: "0" }], ["GAS_TURN_LEASE=turn", { GAS_TURN_LEASE: "turn" }], ["GAS_TURN_STAGING=off", { GAS_TURN_STAGING: "off" }]]) {
  test(`${name}: a turn's own lease ends with it`, async () => {
    await withReplay(extra, async ({ turn, state, ask }) => {
      await ask(TEST_ONLY);
      const first = await turn("test it");
      await ask(INV_ONLY);
      await turn("read it");
      assert.equal(state(first), "DRAINING");
      await ask(TEST_ONLY);
      assert.notEqual(await turn("test it again"), first);
    });
  });
}

test("a session that ends on a lease it took back ends the others, and the next session starts from that lease", async () => {
  await withReplay({}, async ({ gw, turn, ask, close, stored, head }) => {
    await ask(INV_ONLY);
    const inv = await turn("read it");
    await gw.runTool("ls");
    await ask(TEST_ONLY);
    const testing = await turn("test it");
    await gw.runTool("ls");
    assert.equal(head(), testing);
    await ask(INV_ONLY);
    assert.equal(await turn("read it again"), inv);
    assert.equal(head(), inv, "the work's head is a lease that lives after the session");
    await close();
    assert.deepEqual([stored(inv), stored(testing)], ["ACTIVE", "DRAINING"]);
  });
});

test("plan first: a turn with more than one row mints no sibling wider than its ReadOnly lease, and the broker is told the cap", async () => {
  await withReplay({ GAS_PLAN_FIRST: "on" }, async ({ gw, turn, rows }) => {
    const lease = await turn("investigate the bug and run the tests");
    assert.equal(gw.sink.leases().get(lease).envelope, "ReadOnly");
    assert.equal(rowOf(gw, "Investigation").turn_row, true);
    assert.equal(rowOf(gw, "Testing"), null, "no ExecuteLocal sibling before a plan is approved");
    const [admit] = rows("axis.catalog.admit");
    const testing = admit.data.authorities.find((a) => a.label === "Testing");
    assert.deepEqual([testing.mint, testing.lease_id, testing.reason], [false, null, "plan_first"]);
    const ran = await gw.runTool("pytest -q");
    assert.equal(ran.event.envelope, "ReadOnly");
  });
});

test("a session that ends retires the current turn's siblings, and keeps the work root to resume", async () => {
  await withReplay({}, async ({ gw, turn, close, stored }) => {
    const lease = await turn("investigate the bug and run the tests");
    const testing = rowOf(gw, "Testing").lease_id;
    const root = gw.sink.leases().get(lease).parent_lease_id;
    assert.ok(root);
    await close();
    assert.equal(stored(testing), "DRAINING");
    assert.equal(stored(root), "ACTIVE");
  });
});

test("GAS_TURN_LEASE=turn mints a lease per turn, as before", async () => {
  await withGateway({ GAS_TURN_LEASE: "turn" }, async ({ turn, rows, state }) => {
    const first = await turn(TEST);
    const second = await turn(TEST_AGAIN);
    assert.notEqual(second, first);
    assert.equal(state(first), "DRAINING");
    assert.equal(rows("axis.turn_end").length, 1);
    assert.equal(rows("axis.turn_lease_kept").length, 0);
  });
});
