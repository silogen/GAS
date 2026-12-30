// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Live-A shape without Claude: catalog children, ordinal on run, bind-for-call,
// revoke Testing, sibling continues, process holder restored, bodies not in mcpText.

import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { createUnifiedGateway, leaseChannelSock } from "./unified_server.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { catalogSessionView } from "../shared/run_authority.js";
import { loadCatalogFile, defaultCatalogPath } from "../shared/catalog.js";
import { readHead } from "./tool_plane/workspace_seed.js";
import { digestFile } from "../shared/policy_digest.js";
import { askSessionDoor, projectManifest } from "./session_door.js";
import { bringIn, pull } from "./project_client.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CATALOG = join(HERE, "../catalog/deskside.catalog.json");

const okExec = async () => ({
  code: 0,
  stdout: "SECRET_FROM_TESTING",
  stderr: "",
  stderrRaw: "",
  stdoutRaw: "",
  timedOut: false,
  durationMs: 1,
});

// A turn that asks to investigate and run the tests: Testing scores highest, so
// the turn lease is Testing's, ExecuteLocal, and Investigation and Research
// are minted beside it; Remediation asks for approval.
function turnReplay(dir) {
  const path = join(dir, "turn.jev.json");
  writeFileSync(path, JSON.stringify({
    replay: true,
    threshold: 0.7,
    questions: { Investigation: { noul: 0.91 }, Testing: { noul: 0.98 }, Remediation: { noul: 0.82 }, Research: { noul: 0.75 } },
  }));
  return path;
}
const TURN = { messages: [{ role: "user", content: "Investigate the regression and run the tests" }] };

function turnEnv(dir, session, extra = {}) {
  return {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_JEV_REPLAY: turnReplay(dir),
    AXIS_CATALOG: CATALOG,
    AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Research: "L103" }),
    GAS_POLICY_ENGINES: "none",
    ...extra,
  };
}

test("unified: a turn's catalog ordinal binds for the call; revoke Investigation; the turn continues", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-auth-"));
  const env = turnEnv(dir, "sibling-revoke");
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    assert.equal((await gw.classifyRequest(TURN)).envelope, "ExecuteLocal");
    const turnLease = gw.identity.turnLeaseId;
    const minted = (gw.identity.catalogAdmit?.authorities || []).filter((a) => a.mint);
    const research = minted.find((a) => a.label === "Research")?.lease_id;
    assert.deepEqual(
      minted.map((a) => `${a.role_id}:${a.label}:${a.lease_id}`).sort(),
      ["0:Investigation:L102", `1:Testing:${turnLease}`, `3:Research:${research}`],
    );
    assert.equal(minted.find((a) => a.label === "Testing").turn_row, true, "the turn's own row is the turn lease");
    const parent = gw.sink.leases().get(turnLease).parent_lease_id;
    for (const id of ["L102", research]) assert.equal(gw.sink.leases().get(id).parent_lease_id, parent, "the other rows stand beside the turn lease");

    const inv = await gw.runTool("echo notes", undefined, null, 0);
    assert.equal(inv.ran, true);
    assert.equal(inv.event.lease_id, "L102");
    assert.ok(inv.mcpText.includes("SECRET_FROM_TESTING"), "Investigation reads nothing Testing cannot: its output comes back");
    assert.deepEqual(inv.event.output, { to_model: "shown", by: "read_scope" });
    const web = await gw.runTool("echo notes", undefined, null, 3);
    assert.equal(web.event.lease_id, research);
    assert.ok(web.mcpText.includes("SECRET_FROM_TESTING"), "Research's egress is the gateway's, not its sandbox's: its output comes back");
    assert.deepEqual(web.event.output, { to_model: "shown", by: "read_scope" });
    assert.equal(gw.identity.lineage.lease_id, turnLease);
    const unbound = await gw.runTool("echo notes");
    assert.equal(unbound.event.lease_id, turnLease);
    assert.ok(unbound.mcpText.includes("SECRET_FROM_TESTING"), "an unbound call returns its output");
    assert.equal(unbound.event.output, undefined, "the turn's own lease: nothing to decide");

    const revoked = gw.sink.applyLeaseCommand({
      command_id: "revoke:L102",
      op: LEASE_OP.revoke,
      lease_id: "L102",
    });
    assert.equal(revoked.ok, true);

    const after = await gw.runTool("echo SHOULD_STOP", undefined, null, 0);
    assert.equal(after.ran, false);
    assert.equal(after.event.block_reason, "lease_revoked");
    assert.equal(after.event.lease_id, "L102");
    assert.equal(after.durable.sqliteOk, true);
    assert.equal(gw.identity.lineage.lease_id, turnLease);

    const testing = await gw.runTool("ls", undefined, null, 1);
    assert.equal(testing.ran, true);
    assert.equal(testing.event.lease_id, turnLease, "the turn's own row acts on the turn lease");

    const catalog = loadCatalogFile(defaultCatalogPath());
    const view = catalogSessionView(
      gw.identity.catalogAdmit,
      (id) => gw.sink.leases().get(id),
      catalog,
    );
    assert.equal(view.authorities.find((a) => a.role_id === 0).state, "DRAINING");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const refused = db
      .prepare(
        `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
         AND json_extract(data,'$.lease_id')='L102'
         AND json_extract(data,'$.admission.reason')='lease_revoked'`,
      )
      .get().n;
    assert.equal(refused, 1);
    const admit = JSON.parse(db.prepare(`SELECT data FROM events WHERE event='axis.catalog.admit' ORDER BY id LIMIT 1`).get().data);
    assert.deepEqual(admit.held.map((h) => h.label), ["Remediation"], "a row waiting for approval is a held record, not a lease");
    assert.equal(admit.authorities.some((a) => a.label === "Remediation"), false);
    assert.equal(admit.turn_lease_id, turnLease);
    db.close();
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("unified: a row that reads what the turn's own cannot returns digests and says which row would show it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-auth-"));
  const policies = join(dir, "policies");
  cpSync(join(HERE, "../platforms/halo"), policies, { recursive: true });
  const caps = join(policies, "axis-capabilities.yaml");
  writeFileSync(caps, readFileSync(caps, "utf8").replace(/^\s*public: true\n/m, ""));
  writeFileSync(join(policies, "axis-capabilities.digest"), `${digestFile(caps)}\n`);
  const replay = join(dir, "inv.jev.json");
  writeFileSync(replay, JSON.stringify({ replay: true, threshold: 0.7, questions: { Investigation: { noul: 0.98 }, Testing: { noul: 0.9 } } }));
  const env = turnEnv(dir, "reads-more", { AXIS_POLICY_DIR: policies, AXIS_JEV_REPLAY: replay });
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    assert.equal((await gw.classifyRequest(TURN)).envelope, "ReadOnly");
    const tests = await gw.runTool("echo notes", undefined, null, 1);
    assert.equal(tests.ran, true);
    assert.equal(tests.mcpText.includes("SECRET_FROM_TESTING"), false, "/opt/rocm, not declared public, is more than Investigation reads");
    assert.deepEqual(tests.event.output, { to_model: "hidden", reason: "reads_more" });
    assert.match(tests.mcpText, /\[stdout_sha256 [0-9a-f]{64}\]/);
    assert.match(tests.mcpText, /\[output hidden: this ran under row "Testing", not this turn's own row "Investigation"/);
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("unified: a second desk user's checkout comes into work of their own and back to them; the first desk user reaches none of it, then or after a restart", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-desk-user-"));
  const deskUsers = join(dir, "desk-users");
  writeFileSync(deskUsers, "alice\nbob\n");
  const base = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "alice",
    GATEWAY_DESK_USERS_FILE: deskUsers,
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    // A pull here brings the turn's edit, which staging would hold until a release.
    GAS_TURN_STAGING: "off",
  };
  const doorPath = (name) =>
    process.platform === "win32" ? `\\\\.\\pipe\\gas-${name}-${process.pid}-${Math.random().toString(16).slice(2)}` : join(dir, `${name}.sock`);
  const accounts = { 1001: "alice", 1002: "bob" };
  let peer = null;
  const as = (uid) => (peer = { uid, gid: uid, pid: 4000 + uid });
  const sessionDoor = { readPeer: () => peer, lookupAccount: (uid) => (accounts[uid] ? { name: accounts[uid], uid } : null) };
  const fileExec = async (command, ctx = {}) => {
    const [verb, rel, ...text] = command.split(" ");
    const path = join(ctx.cwd, rel);
    if (verb === "edit") writeFileSync(path, `${text.join(" ")}\n`);
    const stdout = existsSync(path) ? readFileSync(path, "utf8") : "";
    return { code: stdout ? 0 : 1, stdout, stderr: "", stderrRaw: "", stdoutRaw: stdout, timedOut: false, durationMs: 1 };
  };
  const checkoutOf = (who, text) => {
    const checkout = join(dir, `${who}-checkout`);
    mkdirSync(join(checkout, "src"), { recursive: true });
    writeFileSync(join(checkout, "src/main.c"), text);
    return checkout;
  };
  const bobCheckout = checkoutOf("bob", "int main(void) { return 0; }\n");
  const aliceCheckout = checkoutOf("alice", "int alice(void) { return 0; }\n");
  const bobEnv = { XDG_STATE_HOME: join(dir, "bob-xdg") };
  const aliceEnv = { XDG_STATE_HOME: join(dir, "alice-xdg") };
  const open = [];
  try {
    // bob, the desk user the installer did not name, starts the session first.
    const gw = createUnifiedGateway({
      env: {
        ...base,
        AXIS_SESSION: "desk-bob",
        AXIS_JEV_REPLAY: turnReplay(dir),
        AXIS_CATALOG: CATALOG,
        AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Research: "L103" }),
        GATEWAY_SESSION_DOOR: doorPath("desk-bob"),
      },
      exec: fileExec,
      sessionDoor,
    });
    open.push(gw);
    await gw.door.listen();
    as(1002);
    const started = await askSessionDoor(gw.door.path, { start: true });
    assert.equal(started.status, 200);
    assert.deepEqual([started.body.user, started.body.uid], ["bob", 1002]);
    const bobIn = await bringIn(gw.door.path, bobCheckout, { env: bobEnv });
    const bobRoot = gw.identity.lineage.lease_id;
    assert.equal(bobIn.root, bobRoot);
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, bobRoot, "src/main.c"), "utf8"), "int main(void) { return 0; }\n");

    // alice is a desk user too, and AXIS_USER names her, but this session is bob's.
    as(1001);
    await assert.rejects(projectManifest(gw.door.path), (e) => e.status === 403 && e.code === "session_belongs_to_another_user");
    await assert.rejects(bringIn(gw.door.path, aliceCheckout, { env: aliceEnv }), (e) => e.code === "session_belongs_to_another_user");
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, bobRoot, "src/main.c"), "utf8"), "int main(void) { return 0; }\n");

    as(1002);
    assert.equal((await gw.classifyRequest(TURN)).envelope, "ExecuteLocal");
    const bobTurn = gw.identity.turnLeaseId;
    const edited = await gw.runTool("edit src/main.c int main(void) { return 1; }", undefined, null, 1);
    assert.equal(edited.event.lease_id, bobTurn);
    assert.equal(readHead(base.AXIS_STATE_ROOT, bobRoot), bobTurn);
    const pulled = await pull(gw.door.path, bobCheckout, { env: bobEnv });
    assert.deepEqual([pulled.lease_id, pulled.written, pulled.receipt], [bobTurn, ["src/main.c"], "recorded"]);
    assert.equal(readFileSync(join(bobCheckout, "src/main.c"), "utf8"), "int main(void) { return 1; }\n");
    assert.equal(readFileSync(join(aliceCheckout, "src/main.c"), "utf8"), "int alice(void) { return 0; }\n");
    open.splice(open.indexOf(gw), 1);
    await gw.close();

    // After a restart on the same state and ledger, alice starts first.
    const gw2 = createUnifiedGateway({ env: { ...base, AXIS_SESSION: "desk-alice", GATEWAY_SESSION_DOOR: doorPath("desk-alice") }, exec: fileExec, sessionDoor });
    open.push(gw2);
    await gw2.door.listen();
    as(1001);
    const listed = await askSessionDoor(gw2.door.path, { work: true });
    assert.deepEqual(listed.body.you, { uid: 1001, user: "alice" });
    assert.ok(!listed.body.work.some((w) => w.lease_id === bobRoot), "bob's work is not offered to alice");
    const resumed = await askSessionDoor(gw2.door.path, { start: true, resume: bobRoot });
    assert.deepEqual([resumed.body.user, resumed.body.lease_id, resumed.body.unbound?.code], ["alice", null, "principal_mismatch"]);
    await assert.rejects(bringIn(gw2.door.path, aliceCheckout, { env: aliceEnv }), (e) => e.status === 409 && e.code === "no_work");
    const fresh = await askSessionDoor(gw2.door.path, { start: true, newWork: true });
    const aliceRoot = fresh.body.lease_id;
    assert.ok(aliceRoot && aliceRoot !== bobRoot, "alice's own new work");
    const aliceIn = await bringIn(gw2.door.path, aliceCheckout, { env: aliceEnv });
    assert.equal(aliceIn.root, aliceRoot);
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, aliceRoot, "src/main.c"), "utf8"), "int alice(void) { return 0; }\n");
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, bobRoot, "src/main.c"), "utf8"), "int main(void) { return 0; }\n", "bob's work-root is untouched");
    assert.deepEqual(Object.keys((await projectManifest(gw2.door.path)).files), ["src/main.c"]);
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, bobTurn, "src/main.c"), "utf8"), "int main(void) { return 1; }\n", "nor are bob's edits");
    open.splice(open.indexOf(gw2), 1);
    await gw2.close();

    const db = new Database(base.AUDIT_DB, { readonly: true });
    const owner = (id) => {
      const r = db.prepare("SELECT principal_user, principal_uid, principal_source FROM leases WHERE lease_id = ?").get(id);
      return [r.principal_user, r.principal_uid, r.principal_source];
    };
    assert.deepEqual(owner(bobRoot), ["bob", 1002, "kernel"], "bob's root is his, not AXIS_USER's");
    assert.deepEqual(owner(bobTurn), ["bob", 1002, "kernel"]);
    assert.deepEqual(owner(aliceRoot), ["alice", 1001, "kernel"]);
    const project = db
      .prepare("SELECT event, data FROM events WHERE event IN ('axis.project_in', 'axis.project_out', 'axis.project_landed') ORDER BY id")
      .all()
      .map((r) => ({ event: r.event, ...JSON.parse(r.data) }));
    assert.deepEqual(
      project.map((e) => [e.event, e.lease_id, e.identity.user, e.identity.uid, e.identity.user_source]),
      [
        ["axis.project_in", bobRoot, "bob", 1002, "kernel"],
        ["axis.project_out", bobTurn, "bob", 1002, "kernel"],
        ["axis.project_landed", bobTurn, "bob", 1002, "kernel"],
        ["axis.project_in", aliceRoot, "alice", 1001, "kernel"],
      ],
    );
    const refused = db
      .prepare("SELECT data FROM events WHERE event = 'axis.session_door' ORDER BY id")
      .all()
      .map((r) => JSON.parse(r.data).refused)
      .filter((r) => r?.route === "project");
    assert.deepEqual(
      refused.map((r) => [r.reason, r.peer_uid, r.peer_user]),
      [["session_belongs_to_another_user", 1001, "alice"], ["session_belongs_to_another_user", 1001, "alice"]],
    );
    db.close();
  } finally {
    for (const g of open) await g.close().catch(() => {});
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
  }
});

test("unified: a turn that rebinds the session mid-call neither changes the call's lease nor is undone by it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-auth-race-"));
  const env = turnEnv(dir, "rebind-race");
  let gw;
  let rebind = false;
  const nextTurn = { lease_id: "L-NEXT-TURN", parent_lease_id: null, lease_epoch: 1, envelope: "ReadOnly" };
  const rebindingExec = async () => {
    if (rebind) gw.identity.bindLease(nextTurn);
    return okExec();
  };
  gw = createUnifiedGateway({ env, exec: rebindingExec });
  try {
    await gw.classifyRequest(TURN);
    rebind = true;
    const out = await gw.runTool("echo notes", undefined, null, 0);
    assert.equal(out.event.lease_id, "L102", "the call keeps the lease it started with");
    assert.equal(gw.identity.lineage.lease_id, "L-NEXT-TURN", "the call's catalog bind does not undo the new turn");
    assert.equal(gw.identity.lineage.envelope, "ReadOnly");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("HARNESS_IN_VM session channel ignores guest authority; lease socket forces bind", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-lease-ch-"));
  const gw = createUnifiedGateway({ env: turnEnv(dir, "lease-channel", { HARNESS_IN_VM: "1" }), exec: okExec });
  try {
    await gw.classifyRequest(TURN);
    const turnLease = gw.identity.turnLeaseId;
    const forged = await gw.runTool("echo SESSION_CLAIM", undefined, null, 0);
    assert.equal(forged.ran, true);
    assert.equal(forged.event.lease_id, turnLease, "session socket must not honor guest Investigation ordinal");
    const bound = await gw.runTool("echo ON_L102", undefined, null, 1, "L102");
    assert.equal(bound.ran, true);
    assert.equal(bound.event.lease_id, "L102", "the lease socket binds, whatever ordinal the guest claims");
    const missing = await gw.runTool("echo NOPE", undefined, null, 1, "L999");
    assert.equal(missing.ran, false);
    assert.equal(missing.event.block_reason, "unknown_lease");
    if (process.platform !== "win32") {
      const ch = join(dir, "channel");
      mkdirSync(ch, { recursive: true, mode: 0o700 });
      await gw.bindLeaseChannels(ch);
      const research = gw.identity.catalogAdmit.authorities.find((a) => a.mint && a.label === "Research").lease_id;
      assert.equal(existsSync(leaseChannelSock(ch, "L102")), true);
      assert.equal(existsSync(leaseChannelSock(ch, research)), true);
      assert.equal(existsSync(leaseChannelSock(ch, turnLease)), false, "the turn lease is the session socket's");
    }
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("I4: install_packages is listed and callable only on the session socket", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "registry-channel-"));
  const env = turnEnv(dir, "registry-channel", { GAS_REGISTRY_HOP: "on", GATEWAY_MCP_TOKEN: "test-token" });
  const gw = createUnifiedGateway({ env, exec: okExec, registryFetch: async () => assert.fail("no registry fetch") });
  const invoke = (socketPath, method, params) => new Promise((resolve, reject) => {
    const req = request({ socketPath, method: "POST", path: "/mcp", agent: false, headers: {
      "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${env.GATEWAY_MCP_TOKEN}`,
    } }, (res) => {
      let data = "";
      res.on("data", (chunk) => { data += chunk; });
      res.on("end", () => resolve(data));
    });
    req.on("error", reject);
    req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }));
  });
  const session = join(dir, "session.sock");
  try {
    await new Promise((resolve) => gw.httpServer.listen(session, resolve));
    await gw.classifyRequest(TURN);
    await gw.bindLeaseChannels(dir);
    const bound = leaseChannelSock(dir, "L102");
    const install = { name: "install_packages", arguments: { authority: "Research", packages: ["sample"] } };
    assert.match(await invoke(session, "tools/list"), /"name":"install_packages"/);
    assert.match(await invoke(session, "tools/call", install), /install_packages refused:/, "session reached the registry router");
    const listed = await invoke(bound, "tools/list");
    assert.match(listed, /"name":"run"/);
    const result = await invoke(bound, "tools/call", install);
    assert.match(result, /Tool install_packages not found/);
    assert.doesNotMatch(listed, /"name":"install_packages"/);
  } finally {
    await new Promise((resolve) => gw.httpServer.close(resolve));
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("lease channels bound at session start follow each turn's catalog children", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-lease-follow-"));
  const ch = join(dir, "channel");
  mkdirSync(ch, { recursive: true, mode: 0o700 });
  const gw = createUnifiedGateway({
    env: turnEnv(dir, "lease-follow", { HARNESS_IN_VM: "1", AXIS_CATALOG_LEASE_MAP: "" }),
    exec: okExec,
  });
  const children = () => (gw.identity.catalogAdmit?.authorities || []).filter((a) => a.mint && a.lease_id && !a.turn_row).map((a) => a.lease_id);
  const of = (label) => gw.identity.catalogAdmit.authorities.find((a) => a.mint && a.label === label).lease_id;
  const until = async (ok) => {
    for (let i = 0; i < 100 && !ok(); i++) await new Promise((r) => setTimeout(r, 20));
    return ok();
  };
  try {
    await gw.bindLeaseChannels(ch);
    await gw.classifyRequest(TURN);
    const first = children();
    assert.equal(first.length, 2);
    assert.equal(await until(() => first.every((id) => existsSync(leaseChannelSock(ch, id)))), true, "the turn's siblings get a channel each");

    const again = [...TURN.messages, { role: "assistant", content: "done" }, { role: "user", content: "Now run the tests again" }];
    await gw.classifyRequest({ messages: again });
    assert.deepEqual(children(), first, "a turn asking for the same authority keeps the siblings");
    assert.equal(first.every((id) => existsSync(leaseChannelSock(ch, id))), true, "and their channels");

    const inv = of("Investigation");
    const research = of("Research");
    assert.equal(gw.sink.applyLeaseCommand({ command_id: `revoke:${inv}`, op: LEASE_OP.revoke, lease_id: inv }).ok, true);
    await gw.classifyRequest({ messages: [...again, { role: "assistant", content: "done" }, { role: "user", content: "Once more" }] });
    const second = children();
    assert.equal(second.length, 2);
    assert.notEqual(of("Investigation"), inv, "a revoked sibling is minted again");
    assert.equal(of("Research"), research, "a sibling that still fits is kept, row by row");
    assert.equal(await until(() => second.every((id) => existsSync(leaseChannelSock(ch, id)))), true, "the next turn's siblings get theirs");
    assert.equal(await until(() => !existsSync(leaseChannelSock(ch, inv))), true, "the revoked sibling's channel closes");
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a failed channel bind does not prevent a sibling channel and is visible in session_info", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-bind-"));
  const ch = join(dir, "channel");
  const failed = leaseChannelSock(ch, "L102");
  const sibling = leaseChannelSock(ch, "L103");
  mkdirSync(ch, { mode: 0o700 });
  mkdirSync(failed);
  const gw = createUnifiedGateway({ env: turnEnv(dir, "lease-bind", { GATEWAY_MCP_TOKEN: "test-token" }), exec: okExec });
  const client = new Client({ name: "channel-test", version: "1" });
  try {
    await gw.bindLeaseChannels(ch);
    await gw.classifyRequest(TURN);
    assert.equal(statSync(sibling).isSocket(), true);
    assert.equal(statSync(sibling).mode & 0o777, 0o600);
    assert.equal(statSync(failed).isDirectory(), true, "GAS does not replace the non-socket path");
    await new Promise((resolve) => gw.httpServer.listen(0, "127.0.0.1", resolve));
    await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${gw.httpServer.address().port}/mcp`), {
      requestInit: { headers: { Authorization: "Bearer test-token" } },
    }));
    const channelError = async () => {
      const result = await client.callTool({ name: "session_info", arguments: {} });
      return JSON.parse(result.content[0].text).catalog.authorities.find((a) => a.lease_id === "L102").channel_error;
    };
    assert.equal(await channelError(), "lease_channel_unavailable");
    await rm(failed, { recursive: true });
    const turn = gw.identity.turnLeaseId;
    await gw.classifyRequest({
      messages: [...TURN.messages, { role: "assistant", content: "done" }, { role: "user", content: "Run the checks again" }],
    });
    assert.equal(gw.identity.turnLeaseId, turn, "the next turn kept the same lease");
    assert.equal(statSync(failed).isSocket(), true);
    assert.equal(await channelError(), undefined);
  } finally {
    await client.close();
    await gw.close();
    await new Promise((resolve) => gw.httpServer.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test("ending a turn closes its channels even when the next lease cannot be minted", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-mint-"));
  const ch = join(dir, "channel");
  mkdirSync(ch, { mode: 0o700 });
  const env = turnEnv(dir, "lease-mint");
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    await gw.classifyRequest(TURN);
    await gw.bindLeaseChannels(ch);
    const channels = ["L102", "L103"].map((id) => leaseChannelSock(ch, id));
    assert.ok(channels.every((sock) => existsSync(sock)));
    const apply = gw.sink.applyLeaseCommand.bind(gw.sink);
    gw.sink.applyLeaseCommand = (cmd) => cmd.op === LEASE_OP.mint ? { ok: false, code: "mint_failed" } : apply(cmd);
    writeFileSync(env.AXIS_JEV_REPLAY, JSON.stringify({ replay: true, threshold: 0.7, questions: {} }));
    await gw.classifyRequest({ messages: [...TURN.messages, { role: "assistant", content: "done" }, { role: "user", content: "Summarize your findings" }] });
    assert.equal(gw.identity.turnLeaseId, null);
    assert.ok(channels.every((sock) => !existsSync(sock)));
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a changed catalog channel stays refused and the gateway reconciles its socket", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-channel-change-"));
  const ch = join(dir, "channel");
  mkdirSync(ch, { mode: 0o700 });
  const catalog = join(dir, "catalog.json");
  const rows = JSON.parse(readFileSync(CATALOG, "utf8"));
  writeFileSync(catalog, JSON.stringify(rows));
  const gw = createUnifiedGateway({ env: turnEnv(dir, "lease-change", { AXIS_CATALOG: catalog }), exec: okExec });
  try {
    await gw.bindLeaseChannels(ch);
    await gw.classifyRequest(TURN);
    const old = leaseChannelSock(ch, "L102");
    const sibling = leaseChannelSock(ch, "L103");
    assert.ok(existsSync(old) && existsSync(sibling));
    rows.rows.find((row) => row.label === "Investigation").approval = "require_approval";
    writeFileSync(catalog, JSON.stringify(rows));
    const result = await gw.runTool("echo status", undefined, null, undefined, "L102");
    assert.equal(result.ran, false);
    assert.equal(result.event.block_reason, "authority_changed");
    assert.equal(result.event.lease_id, "L102");
    assert.equal(existsSync(old), false);
    assert.equal(existsSync(sibling), true);
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("replacing a parent removes its already-revoked child's channel", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-parent-change-"));
  const ch = join(dir, "channel");
  mkdirSync(ch, { mode: 0o700 });
  const catalog = join(dir, "catalog.json");
  const data = JSON.parse(readFileSync(CATALOG, "utf8"));
  writeFileSync(catalog, JSON.stringify(data));
  const gw = createUnifiedGateway({ env: turnEnv(dir, "parent-change", { AXIS_CATALOG: catalog }), exec: okExec });
  try {
    await gw.bindLeaseChannels(ch);
    await gw.classifyRequest(TURN);
    const before = gw.identity.turnLeaseId;
    const retired = leaseChannelSock(ch, "L102");
    assert.equal(existsSync(retired), true);
    assert.equal(gw.sink.applyLeaseCommand({ command_id: "revoke-investigation", op: LEASE_OP.revoke, lease_id: "L102" }).ok, true);
    data.rows.find((row) => row.label === "Testing").envelope = "ReadOnly";
    writeFileSync(catalog, JSON.stringify(data));
    await gw.runTool("echo status");
    assert.ok(gw.identity.turnLeaseId && gw.identity.turnLeaseId !== before, "the turn received a replacement");
    assert.equal(existsSync(retired), false);
    const child = gw.identity.catalogAdmit.authorities.find((a) => a.label === "Investigation");
    assert.equal(child.mint, false);
    assert.equal(child.lease_id, null);
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a replacement child channel is used only by a separate request", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-child-change-"));
  const ch = join(dir, "channel");
  mkdirSync(ch, { mode: 0o700 });
  const catalog = join(dir, "catalog.json");
  const data = JSON.parse(readFileSync(CATALOG, "utf8"));
  const row = data.rows.find((r) => r.label === "Investigation");
  row.envelope = "ExecuteLocal";
  writeFileSync(catalog, JSON.stringify(data));
  const env = turnEnv(dir, "child-change", { AXIS_CATALOG: catalog, AXIS_CATALOG_LEASE_MAP: "" });
  const gw = createUnifiedGateway({ env, exec: okExec });
  const child = () => gw.identity.catalogAdmit.authorities.find((a) => a.label === row.label).lease_id;
  try {
    await gw.bindLeaseChannels(ch);
    await gw.classifyRequest(TURN);
    const before = child();
    assert.ok(before);
    row.envelope = "ReadOnly";
    writeFileSync(catalog, JSON.stringify(data));
    const refused = await gw.runTool("echo status", undefined, null, undefined, before);
    assert.equal(refused.ran, false);
    assert.equal(refused.event.lease_id, before);
    const after = child();
    assert.ok(after && after !== before);
    assert.equal(existsSync(leaseChannelSock(ch, before)), false);
    assert.equal(existsSync(leaseChannelSock(ch, after)), true);
    const accepted = await gw.runTool("echo status", undefined, null, undefined, after);
    assert.equal(accepted.ran, true);
    assert.equal(accepted.event.lease_id, after);
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a new catalog sibling sees project files without taking the checkout head", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-child-work-"));
  // Investigation leads: the turn lease is ReadOnly, and Testing is an
  // ExecuteLocal sibling beside it.
  const replay = join(dir, "investigate.jev.json");
  writeFileSync(replay, JSON.stringify({
    replay: true,
    threshold: 0.7,
    questions: { Investigation: { noul: 0.98 }, Testing: { noul: 0.91 }, Remediation: { noul: 0.1 }, Research: { noul: 0.1 } },
  }));
  const env = turnEnv(dir, "lease-work", { AXIS_JEV_REPLAY: replay, AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Testing: "L103" }) });
  const seen = [];
  const gw = createUnifiedGateway({
    env,
    exec: async (command, { cwd }) => {
      const file = join(cwd, "main.txt");
      seen.push(existsSync(file) ? readFileSync(file, "utf8") : null);
      if (command === "echo child > main.txt") writeFileSync(file, "child\n");
      return okExec();
    },
  });
  try {
    await gw.ensureSession();
    const root = gw.identity.lineage.lease_id;
    const checkout = join(env.AXIS_STATE_ROOT, root);
    mkdirSync(checkout, { recursive: true });
    writeFileSync(join(checkout, "main.txt"), "checkout\n");
    assert.equal((await gw.classifyRequest(TURN)).envelope, "ReadOnly");
    const child = await gw.runTool("cat main.txt", undefined, null, undefined, "L103");
    assert.equal(child.event.lease_id, "L103");
    assert.equal(child.ran, true);
    const edited = await gw.runTool("echo child > main.txt", undefined, null, undefined, "L103");
    assert.equal(edited.event.lease_id, "L103");
    assert.equal(edited.ran, true);
    assert.equal(readHead(env.AXIS_STATE_ROOT, root), null, "a child is never the project head");
    assert.equal((await gw.runTool("cat main.txt")).ran, true);
    assert.deepEqual(seen, ["checkout\n", "checkout\n", "checkout\n"], "the turn follows the checkout, not a child's private edits");
    assert.equal(readHead(env.AXIS_STATE_ROOT, root), gw.identity.turnLeaseId);
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("an in-flight call finishes after its lease is revoked; the next is lease_revoked (not a stop button)", { timeout: 15_000 }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-inflight-"));
  let releaseExec;
  const started = new Promise((resolve) => {
    releaseExec = resolve;
  });
  let delay = false;
  const delayedExec = async () => {
    if (!delay) return okExec();
    delay = false;
    releaseExec();
    await new Promise((r) => setTimeout(r, 400));
    return {
      code: 0,
      stdout: "INFLIGHT_DONE",
      stderr: "",
      stderrRaw: "",
      stdoutRaw: "INFLIGHT_DONE",
      timedOut: false,
      durationMs: 400,
    };
  };
  const gw = createUnifiedGateway({ env: turnEnv(dir, "inflight-revoke"), exec: delayedExec });
  try {
    await gw.classifyRequest(TURN);
    const turnLease = gw.identity.turnLeaseId;
    delay = true;
    const running = gw.runTool("sleep-inflight", undefined, null, 0);
    await started;
    const revoked = gw.sink.applyLeaseCommand({
      command_id: "revoke:L102:inflight",
      op: LEASE_OP.revoke,
      lease_id: "L102",
    });
    assert.equal(revoked.ok, true);
    const inflight = await running;
    assert.equal(inflight.ran, true, "in-flight AXIS must finish after revoke");
    assert.equal(inflight.event.lease_id, "L102");
    assert.equal(inflight.event.block_reason, null);

    const after = await gw.runTool("echo SHOULD_STOP", undefined, null, 0);
    assert.equal(after.ran, false);
    assert.equal(after.event.block_reason, "lease_revoked");

    const sibling = await gw.runTool("echo SIBLING_OK", undefined, null, 1);
    assert.equal(sibling.ran, true);
    assert.equal(sibling.event.lease_id, turnLease);
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a classified Testing turn keeps its own row on the turn lease, and a revoked sibling refuses", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-turn-row-"));
  const gw = createUnifiedGateway({ env: turnEnv(dir, "turn-row"), exec: okExec });
  try {
    await gw.classifyRequest(TURN);
    const turnLease = gw.identity.turnLeaseId;
    assert.ok(turnLease);
    assert.notEqual(turnLease, "L103");

    const claim = await gw.runTool("echo notes", undefined, null, 1);
    assert.equal(claim.ran, true);
    assert.equal(claim.event.lease_id, turnLease, "the turn's own row acts on the turn lease");
    assert.ok(claim.mcpText.includes("SECRET_FROM_TESTING"), "the turn lease returns its output");

    const channel = await gw.runTool("echo ON_L103", undefined, null, 1, "L103");
    assert.equal(channel.ran, true);
    assert.equal(channel.event.lease_id, "L103", "the lease channel stays on its minted sibling");
    assert.ok(channel.mcpText.includes("SECRET_FROM_TESTING"), "a sibling that reads nothing more returns its output");
    assert.deepEqual(channel.event.output, { to_model: "shown", by: "read_scope" });

    const revoked = gw.sink.applyLeaseCommand({ command_id: "revoke:L103:turn", op: LEASE_OP.revoke, lease_id: "L103" });
    assert.equal(revoked.ok, true);

    const own = await gw.runTool("echo notes", undefined, null, 1);
    assert.equal(own.ran, true, "revoking a sibling leaves the turn lease");
    assert.equal(own.event.lease_id, turnLease);
    const afterClaim = await gw.runTool("echo SHOULD_STOP", undefined, null, 3);
    assert.equal(afterClaim.ran, false);
    assert.equal(afterClaim.event.block_reason, "lease_revoked");
    assert.equal(afterClaim.event.lease_id, "L103");
    const afterChannel = await gw.runTool("echo SHOULD_STOP", undefined, null, 1, "L103");
    assert.equal(afterChannel.ran, false);
    assert.equal(afterChannel.event.block_reason, "lease_revoked");
    assert.equal(afterChannel.event.lease_id, "L103");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("HARNESS_IN_VM classified turn: the lease channel stays on its child", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-turn-row-vm-"));
  const gw = createUnifiedGateway({ env: turnEnv(dir, "turn-row-vm", { HARNESS_IN_VM: "1" }), exec: okExec });
  try {
    await gw.classifyRequest(TURN);
    const channel = await gw.runTool("echo ON_L103", undefined, null, 1, "L103");
    assert.equal(channel.ran, true);
    assert.equal(channel.event.lease_id, "L103");
    assert.deepEqual(channel.event.output, { to_model: "shown", by: "read_scope" });
    const revoked = gw.sink.applyLeaseCommand({ command_id: "revoke:L103:vm", op: LEASE_OP.revoke, lease_id: "L103" });
    assert.equal(revoked.ok, true);
    const after = await gw.runTool("echo SHOULD_STOP", undefined, null, 1, "L103");
    assert.equal(after.ran, false);
    assert.equal(after.event.block_reason, "lease_revoked");
    assert.equal(after.event.lease_id, "L103");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});
