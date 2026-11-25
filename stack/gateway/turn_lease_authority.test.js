// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A turn's lease lasts as long as its authority (GAS_TURN_LEASE=authority,
// the default): a new turn that asks for exactly what the current turn's
// lease was minted under keeps that lease and its catalog children, recorded
// as axis.turn_lease_kept, so what the work built in the lease stays. A turn
// that asks for more or for less, a session tainted since, a catalog edited
// since, or a lease that no longer lives ends the turn as before.
// GAS_TURN_LEASE=turn mints one per turn.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { retireLeaseCone } from "./tool_plane/broker.js";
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

async function withGateway(extra, fn) {
  const dir = await mkdtemp(join(tmpdir(), "turn-lease-"));
  const upstream = await fakeUpstream();
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "turn-lease",
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    LEMON_UPSTREAM: upstream.url,
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    ...extra,
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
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
  try {
    await fn({ gw, turn, rows, state, children });
  } finally {
    await gw.close();
    await new Promise((r) => gw.httpServer.close(r));
    await new Promise((r) => upstream.srv.close(r));
    await rm(dir, { recursive: true, force: true });
  }
}

const classified = (rows) => rows("llm.turn_classified").map((r) => [r.data.classification?.envelope ?? r.data.envelope, r.data.classification?.category ?? r.data.category]);

test("a turn that asks for the same authority keeps the lease and its catalog children, and says so in the ledger", async () => {
  await withGateway({}, async ({ gw, turn, rows, state, children }) => {
    const first = await turn(TEST);
    const firstTurn = gw.getTurn();
    const kids = children();
    assert.ok(kids.length > 0, "the turn minted catalog children");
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
      catalog: kids,
    });
    assert.notEqual(kept[0].data.kept.turn, firstTurn);
  });
});

test("a turn that asks for less ends the turn and mints a narrower lease", async () => {
  await withGateway({}, async ({ turn, rows, state }) => {
    const first = await turn(TEST);
    const second = await turn(INVESTIGATE);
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
  await withGateway({ AXIS_CATALOG: join(tmpdir(), "turn-lease-missing.catalog.json") }, async ({ turn, rows }) => {
    const first = await turn(INVESTIGATE);
    const second = await turn(INVESTIGATE_AGAIN);
    assert.deepEqual(rows("llm.turn_classified").map((r) => r.data.classification?.source ?? r.data.source), ["fail_closed", "fail_closed"]);
    assert.notEqual(second, first);
    assert.equal(rows("axis.turn_lease_kept").length, 0);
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
