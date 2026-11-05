// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The delegate tool with GAS_BROKER_SOCKET: the subagent's lease, its own
// turn and its run are the broker's writes, made for two gateways in one
// process; neither opens a ledger, and the subagent's work ends revoked.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { startBrokerProcess } from "./test_support.js";
import { createUnifiedGateway } from "../gateway/unified_server.js";
import { askSessionDoor } from "../gateway/session_door.js";

const HARNESS = fileURLToPath(new URL("../shared/testing/fake_subagent.mjs", import.meta.url));
const echoExec = async (command) => ({
  code: 0, stdout: `ran ${command}`, stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

function startUpstream() {
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        type: "message", role: "assistant", content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 },
      }));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` })));
}

test("through the broker process, delegate mints the subagent's lease under the turn and no gateway opens a ledger", async (t) => {
  const broker = await startBrokerProcess(t);
  const dir = await mkdtemp(join(tmpdir(), "delegate-broker-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const up = await startUpstream();
  t.after(() => up.server.close());
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME ?? dir,
    GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET,
    AUDIT_DB: join(dir, "gateway", "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gw-parent",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    LEMON_UPSTREAM: up.url,
    LEMON_TRANSLATE_LOCAL: "0",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GAS_DELEGATE: "on",
    GAS_DELEGATE_HARNESS: HARNESS,
  };
  const gw = createUnifiedGateway({ env, exec: echoExec });
  t.after(() => gw.close());
  await gw.classifyRequest({ messages: [{ role: "user", content: "investigate the logs and read the config" }] });
  await gw.runTool("cat config.yaml");
  const turn = gw.identity.turnLeaseId;

  const out = await gw.delegate("run the tests RUN<<pytest -q>>");
  assert.equal(out.outcome, "answered", out.text);
  assert.equal(out.envelope, "ReadOnly", "no wider than the ReadOnly turn");
  assert.match(JSON.parse(out.answer).runs[0].text, /ran pytest -q/);

  const db = broker.db();
  const row = (id) => db.prepare("SELECT parent_lease_id, envelope, state FROM leases WHERE lease_id = ?").get(id);
  const own = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id = ?").get(out.lease)?.lease_id;
  const subagentLease = { ...row(out.lease) };
  const ownState = own ? row(own).state : null;
  const call = db
    .prepare("SELECT lease_id, data FROM events WHERE event = 'axis.toolcall' AND session = ?")
    .get(out.session);
  const subagent = db
    .prepare("SELECT event FROM events WHERE event LIKE 'axis.subagent.%' AND session = 'gw-parent' ORDER BY id")
    .all()
    .map((r) => r.event);
  db.close();
  assert.deepEqual(subagentLease, { parent_lease_id: turn, envelope: "ReadOnly", state: "DRAINING" });
  assert.ok(own, "the subagent's own turn is in the broker's ledger, under its lease");
  assert.equal(ownState, "DRAINING");
  assert.equal(call.lease_id, own);
  assert.equal(JSON.parse(call.data).envelope, "ReadOnly");
  assert.deepEqual(subagent, ["axis.subagent.start", "axis.subagent.end"]);
  assert.equal(existsSync(env.AUDIT_DB), false, "neither gateway opened a ledger of its own");
});

test("through the broker process, behind a session door, a subagent acts as the user the kernel named", async (t) => {
  const broker = await startBrokerProcess(t);
  const dir = await mkdtemp(join(tmpdir(), "delegate-broker-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const up = await startUpstream();
  t.after(() => up.server.close());
  // Not this process's own uid, so a subagent acting as the gateway's account would not pass.
  const desk = { uid: 2001, gid: 2001, pid: 4242 };
  const gw = createUnifiedGateway({
    env: {
      PATH: process.env.PATH,
      HOME: process.env.HOME ?? dir,
      GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET,
      AUDIT_DB: join(dir, "gateway", "audit.db"),
      GAS_POLICY_ENGINES: "none",
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "gw-parent",
      AXIS_USER: "alice",
      LEMON_CLASSIFY: "on",
      LEMON_CLASSIFY_MODE: "keyword",
      LEMON_UPSTREAM: up.url,
      LEMON_TRANSLATE_LOCAL: "0",
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GAS_DELEGATE: "on",
      GAS_DELEGATE_HARNESS: HARNESS,
      GATEWAY_SESSION_DOOR: join(dir, "door.sock"),
    },
    exec: echoExec,
    sessionDoor: { readPeer: () => desk, lookupAccount: (uid) => (uid === desk.uid ? { name: "alice", uid } : null) },
  });
  t.after(() => gw.close());
  await gw.door.listen();
  assert.equal((await askSessionDoor(gw.door.path, { start: true })).status, 200);
  await gw.classifyRequest({ messages: [{ role: "user", content: "run the tests" }] });
  await gw.runTool("pytest -q");

  const out = await gw.delegate("run the tests RUN<<pytest -x>>");
  assert.equal(out.outcome, "answered", out.text);
  const [run] = JSON.parse(out.answer).runs;
  assert.equal(run.isError, false, run.text);
  assert.match(run.text, /ran pytest -x/);

  const db = broker.db();
  const owner = db.prepare("SELECT principal_uid, principal_source FROM leases WHERE lease_id = ?").get(out.lease);
  const mismatches = db.prepare("SELECT COUNT(*) AS n FROM events WHERE event = 'axis.lineage.principal_mismatch'").get().n;
  const start = JSON.parse(db.prepare("SELECT data FROM events WHERE event = 'axis.session_start' AND session = ?").get(out.session).data);
  db.close();
  assert.deepEqual({ ...owner }, { principal_uid: 2001, principal_source: "kernel" });
  assert.equal(mismatches, 0);
  assert.deepEqual([start.identity.uid, start.identity.user_source, start.session_door], [2001, "kernel", { session: "gw-parent" }]);
});

test("through the broker process, the broker's own subagent limits hold whatever a gateway's env says", async (t) => {
  const broker = await startBrokerProcess(t, { GAS_DELEGATE_DEPTH: "1" });
  const dir = await mkdtemp(join(tmpdir(), "delegate-broker-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const up = await startUpstream();
  t.after(() => up.server.close());
  const gw = createUnifiedGateway({
    env: {
      PATH: process.env.PATH,
      HOME: process.env.HOME ?? dir,
      GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET,
      AUDIT_DB: join(dir, "gateway", "audit.db"),
      GAS_POLICY_ENGINES: "none",
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "gw-parent",
      AXIS_USER: "alice",
      LEMON_CLASSIFY: "on",
      LEMON_CLASSIFY_MODE: "keyword",
      LEMON_UPSTREAM: up.url,
      LEMON_TRANSLATE_LOCAL: "0",
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GAS_DELEGATE: "on",
      GAS_DELEGATE_HARNESS: HARNESS,
      GAS_DELEGATE_DEPTH: "3",
    },
    exec: echoExec,
  });
  t.after(() => gw.close());
  await gw.classifyRequest({ messages: [{ role: "user", content: "run the tests" }] });
  await gw.runTool("pytest -q");

  const out = await gw.delegate("run the tests DELEGATE[[run the tests RUN<<pytest -q>>]]");
  assert.equal(out.outcome, "answered", out.text);
  const one = JSON.parse(out.answer);
  assert.ok(one.tools.includes("delegate"), "the gateway's env offers it");
  assert.equal(one.delegated[0].isError, true);
  assert.match(one.delegated[0].text, /^delegate refused: subagent_depth: sub-agents may be 1 level\(s\) deep, and this one would be level 2\./);

  const db = broker.db();
  const depth = db.prepare("SELECT subagent_depth FROM leases WHERE lease_id = ?").get(out.lease).subagent_depth;
  const refused = db
    .prepare("SELECT data FROM events WHERE event = 'axis.subagent.refused'")
    .all()
    .map((r) => JSON.parse(r.data).subagent);
  db.close();
  assert.equal(depth, 1);
  assert.deepEqual(refused.map((r) => [r.reason, r.depth, r.limits.depth]), [["subagent_depth", 2, 1]]);
});
