// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A session's token is the right to drive its model calls, and so its turns.
// A call without it, from a subagent's harness or any other process that
// reaches the port, is refused and recorded before the inference plane reads
// it: no turn starts, ends or changes. The next turn's end is recorded too.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { commitTurnChild } from "./tool_plane/broker.js";
import {
  createRefusalLog,
  credentialDigest,
  credentialOk,
  isReachabilityProbe,
  modelAuthMode,
  presentedCredentials,
} from "./model_auth.js";

const INVESTIGATE = "investigate and read the logs to inspect the bug";
const TEST = "run the tests and check the build";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

/** An Anthropic-shaped upstream that records what reached it. */
async function fakeUpstream() {
  const seen = [];
  const srv = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      seen.push({ url: req.url, headers: { ...req.headers } });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        id: "msg_t", type: "message", role: "assistant", model: "t",
        content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn", usage: { input_tokens: 3, output_tokens: 1 },
      }));
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return { srv, seen, url: `http://127.0.0.1:${srv.address().port}` };
}

async function withSetup(fn) {
  const dir = await mkdtemp(join(tmpdir(), "model-auth-"));
  const upstream = await fakeUpstream();
  const gateways = [];
  const open = async (extra) => {
    const env = {
      AUDIT_DB: join(dir, "audit.db"),
      AXIS_STATE_ROOT: join(dir, extra.AXIS_SESSION),
      GAS_POLICY_AUTHORITY: "none",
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
    const entry = { gw, env, port: gw.httpServer.address().port, closed: false };
    entry.close = async () => {
      if (entry.closed) return;
      entry.closed = true;
      await gw.close();
      await new Promise((r) => gw.httpServer.close(r));
    };
    gateways.push(entry);
    return entry;
  };
  const db = () => new Database(join(dir, "audit.db"), { readonly: true });
  try {
    await fn({ open, upstream, db });
  } finally {
    for (const g of gateways.reverse()) await g.close();
    await new Promise((r) => upstream.srv.close(r));
    await rm(dir, { recursive: true, force: true });
  }
}

async function modelCall(port, content, headers = {}) {
  const res = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({ model: "t", max_tokens: 8, messages: [{ role: "user", content }] }),
  });
  return { status: res.status, body: await res.json().catch(() => null) };
}

/** A subagent's lease under `turn`, as mint_child_lease.mjs mints it. */
function mintSubagent(gw, turn) {
  const res = commitTurnChild(gw.sink, {
    identity: { lineage: { campaign_id: gw.identity.lineage.campaign_id, lease_id: turn } },
    envelope: "ReadOnly",
    approval: "allow",
    parent_lease_id: turn,
  });
  assert.equal(res?.minted, true);
  return res.lease.lease_id;
}

function rows(db, event) {
  return db.prepare("SELECT session, lease_id, data FROM events WHERE event = ? ORDER BY id").all(event)
    .map((r) => ({ ...r, data: JSON.parse(r.data) }));
}

const stateOf = (db, id) => db.prepare("SELECT state FROM leases WHERE lease_id = ?").get(id)?.state;

test("model auth is off by default, and on when asked, in production, and for a subagent's session", () => {
  assert.equal(modelAuthMode({}), "off");
  assert.equal(modelAuthMode({ GATEWAY_MODEL_AUTH: "token" }), "token");
  assert.equal(modelAuthMode({}, { production: true }), "token");
  assert.equal(modelAuthMode({ AXIS_PARENT_LEASE_ID: "L1" }), "token");
  assert.equal(modelAuthMode({ AXIS_PARENT_LEASE_ID: "L1", GATEWAY_MODEL_AUTH: "off" }), "token");
  assert.throws(() => modelAuthMode({ GATEWAY_MODEL_AUTH: "on" }), /off\|token/);
});

test("either header can carry the token, and a digest names a credential without holding it", () => {
  assert.deepEqual(presentedCredentials({ authorization: "Bearer abc", "x-api-key": "def" }), ["abc", "def"]);
  assert.deepEqual(presentedCredentials({ authorization: "Basic abc" }), []);
  assert.equal(credentialOk(["dummy", "tok"], "tok"), true);
  assert.equal(credentialOk(["tok2"], "tok"), false);
  assert.equal(credentialOk([], "tok"), false);
  assert.equal(credentialOk(["tok"], ""), false);
  const d = credentialDigest("secret-token");
  assert.match(d, /^sha256:[0-9a-f]{16}$/);
  assert.equal(credentialDigest("secret-token"), d);
  assert.equal(credentialDigest(null), null);
  assert.equal(isReachabilityProbe("HEAD", "/"), true);
  assert.equal(isReachabilityProbe("GET", "/"), false);
  assert.equal(isReachabilityProbe("HEAD", "/v1/models"), false);
});

test("refusals are written at once, then at most one per interval; rows and their suppressed count add up to every refusal", () => {
  let t = 0;
  const written = [];
  const refusals = createRefusalLog({ write: (r) => written.push(r), intervalMs: 10, now: () => t });
  refusals.refused({ n: 1 });
  t = 1;
  refusals.refused({ n: 2 });
  t = 2;
  refusals.refused({ n: 3 });
  assert.deepEqual(written, [{ n: 1, suppressed: 0 }]);
  t = 20;
  refusals.refused({ n: 4 });
  assert.deepEqual(written[1], { n: 4, suppressed: 2 });
  t = 21;
  refusals.refused({ n: 5 });
  refusals.close();
  assert.deepEqual(written[2], { n: 5, suppressed: 0 });
  assert.equal(written.length + written.reduce((s, r) => s + r.suppressed, 0), 5);
  refusals.close();
  assert.equal(written.length, 3);
});

test("a model call without the session's token is refused before classification: the turn and a subagent under it stay, and the refusal is recorded", async () => {
  await withSetup(async ({ open, upstream, db }) => {
    const parent = await open({ AXIS_SESSION: "parent", GATEWAY_MODEL_AUTH: "token", GATEWAY_MCP_TOKEN: "parent-token" });
    assert.equal((await modelCall(parent.port, INVESTIGATE, { authorization: "Bearer parent-token" })).status, 200);
    const turn = parent.gw.identity.turnLeaseId;
    const turnNo = parent.gw.getTurn();
    assert.ok(turn);
    const subagent = mintSubagent(parent.gw, turn);
    const reached = upstream.seen.length;

    const none = await modelCall(parent.port, TEST);
    assert.equal(none.status, 401);
    assert.equal(none.body?.error?.type, "authentication_error");
    assert.equal((await modelCall(parent.port, TEST, { "x-api-key": "not-the-token" })).status, 401);

    assert.equal(upstream.seen.length, reached, "a refused call never reaches the upstream");
    assert.equal(parent.gw.identity.turnLeaseId, turn);
    assert.equal(parent.gw.getTurn(), turnNo);
    let d = db();
    assert.equal(stateOf(d, turn), "ACTIVE");
    assert.equal(stateOf(d, subagent), "ACTIVE");
    assert.equal(rows(d, "llm.turn_classified").length, 1);
    assert.equal(rows(d, "llm.request").length, 1);
    assert.equal(rows(d, "axis.turn_end").length, 0);
    const first = rows(d, "axis.model_auth_denied");
    d.close();
    assert.equal(first.length, 1, "the second refusal waits for the interval");
    assert.equal(first[0].session, "parent");
    assert.equal(first[0].lease_id, turn);
    const { at, client: _client, ...auth } = first[0].data.model_auth;
    assert.equal(typeof at, "number");
    assert.deepEqual(auth, {
      reason: "missing",
      method: "POST",
      path: "/v1/messages",
      credential_digest: null,
      turn: turnNo,
      turn_lease_id: turn,
      suppressed: 0,
    });

    // Only the session's own token moves the turn.
    assert.equal((await modelCall(parent.port, TEST, { authorization: "Bearer parent-token" })).status, 200);
    assert.notEqual(parent.gw.identity.turnLeaseId, turn);

    await parent.close();
    d = db();
    const all = rows(d, "axis.model_auth_denied");
    d.close();
    assert.equal(all.length, 2, "close writes the refusal still pending");
    assert.equal(all[1].lease_id, turn, "a held-back refusal keeps the turn it was refused in");
    assert.equal(all[1].data.model_auth.turn_lease_id, turn);
    assert.equal(all[1].data.model_auth.reason, "mismatch");
    assert.equal(all[1].data.model_auth.credential_digest, credentialDigest("not-the-token"));
    assert.equal(all[1].data.model_auth.suppressed, 0);
  });
});

test("a subagent's token drives only its own session: refused on the parent, and its own session needs it", async () => {
  await withSetup(async ({ open, db }) => {
    const parent = await open({ AXIS_SESSION: "parent", GATEWAY_MODEL_AUTH: "token", GATEWAY_MCP_TOKEN: "parent-token" });
    assert.equal((await modelCall(parent.port, INVESTIGATE, { authorization: "Bearer parent-token" })).status, 200);
    const turn = parent.gw.identity.turnLeaseId;
    const subagent = mintSubagent(parent.gw, turn);
    // No GATEWAY_MODEL_AUTH: a session presenting a delegated lease needs its token anyway.
    const sub = await open({
      AXIS_SESSION: "subagent",
      AXIS_LEASE_ID: subagent,
      AXIS_PARENT_LEASE_ID: turn,
      AXIS_ENVELOPE: "ReadOnly",
      GATEWAY_MCP_TOKEN: "subagent-token",
    });
    assert.equal(sub.gw.cfg.modelAuth, "token");

    assert.equal((await modelCall(parent.port, TEST, { authorization: "Bearer subagent-token" })).status, 401);
    assert.equal(parent.gw.identity.turnLeaseId, turn);
    assert.equal((await modelCall(sub.port, TEST)).status, 401);
    assert.equal(sub.gw.identity.turnLeaseId ?? null, null);

    assert.equal((await modelCall(sub.port, TEST, { authorization: "Bearer subagent-token" })).status, 200);
    assert.ok(sub.gw.identity.turnLeaseId, "its own token starts its own turn");
    assert.equal(parent.gw.identity.turnLeaseId, turn);

    const d = db();
    assert.equal(stateOf(d, turn), "ACTIVE");
    assert.equal(stateOf(d, subagent), "ACTIVE");
    const denied = rows(d, "axis.model_auth_denied");
    const classified = rows(d, "llm.turn_classified");
    d.close();
    assert.deepEqual(denied.map((r) => [r.session, r.data.model_auth.reason]), [["parent", "mismatch"], ["subagent", "missing"]]);
    assert.equal(denied[0].data.model_auth.credential_digest, credentialDigest("subagent-token"));
    assert.deepEqual(classified.map((r) => r.session), ["parent", "subagent"]);
  });
});

test("Claude Code's bare HEAD / is answered by the gateway without a token; GET / still needs it", async () => {
  await withSetup(async ({ open, upstream, db }) => {
    const gw = await open({ AXIS_SESSION: "probe", GATEWAY_MODEL_AUTH: "token", GATEWAY_MCP_TOKEN: "tok" });
    const head = await fetch(`http://127.0.0.1:${gw.port}/`, { method: "HEAD" });
    assert.equal(head.status, 200);
    assert.equal((await fetch(`http://127.0.0.1:${gw.port}/`)).status, 401);
    assert.equal(upstream.seen.length, 0, "neither reached the upstream");
    await gw.close();
    const d = db();
    const denied = rows(d, "axis.model_auth_denied");
    d.close();
    assert.deepEqual(denied.map((r) => [r.data.model_auth.method, r.data.model_auth.path]), [["GET", "/"]]);
  });
});

test("the session's token never reaches the upstream", async () => {
  await withSetup(async ({ open, upstream }) => {
    const gw = await open({ AXIS_SESSION: "strip", GATEWAY_MODEL_AUTH: "token", GATEWAY_MCP_TOKEN: "tok" });
    assert.equal((await modelCall(gw.port, INVESTIGATE, { authorization: "Bearer tok" })).status, 200);
    assert.equal((await modelCall(gw.port, TEST, { "x-api-key": "tok" })).status, 200);
    assert.equal(upstream.seen.length, 2);
    for (const { headers } of upstream.seen) {
      assert.equal(headers.authorization, undefined);
      assert.equal(headers["x-api-key"], undefined);
    }
  });
});

test("the next turn ends the previous one: axis.turn_end, on its trace, names its lease and every lease the revoke reached", async () => {
  await withSetup(async ({ open, db }) => {
    const gw = await open({ AXIS_SESSION: "turns" });
    assert.equal((await modelCall(gw.port, INVESTIGATE)).status, 200);
    const turn = gw.gw.identity.turnLeaseId;
    const turnNo = gw.gw.getTurn();
    const subagent = mintSubagent(gw.gw, turn);
    assert.equal((await modelCall(gw.port, TEST)).status, 200);

    const d = db();
    const ends = rows(d, "axis.turn_end");
    const [classified] = rows(d, "llm.turn_classified");
    assert.equal(stateOf(d, turn), "DRAINING");
    assert.equal(stateOf(d, subagent), "DRAINING");
    d.close();
    assert.equal(ends.length, 1);
    assert.equal(ends[0].session, "turns");
    assert.equal(ends[0].lease_id, turn);
    const { revoked, ...end } = ends[0].data.turn_end;
    assert.deepEqual(end, { turn: turnNo, lease_id: turn, reason: "next_turn", next_turn: gw.gw.getTurn() });
    assert.ok(revoked.includes(turn) && revoked.includes(subagent), JSON.stringify(revoked));
    assert.equal(ends[0].data.trace_id, classified.data.trace_id);
    assert.equal(ends[0].data.parent_span_id, classified.data.parent_span_id);
  });
});
