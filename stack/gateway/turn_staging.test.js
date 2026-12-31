// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS_TURN_STAGING=on through the unified gateway (gateway/staging_plane.js):
// a publish row's calls commit to the turn's staging, the turn's other leases
// are brought up to it before their calls (on the host, or through their
// inbox and the apply program in the sandbox), and only release moves the
// head the developer pulls. The helper is faked with a filesystem of its
// own; the apply program runs under the local python.

import { test } from "node:test";
import assert from "node:assert/strict";
import { perCallPin, perCallEvidence } from "../shared/testing/sandbox_evidence.js";
import { execFile, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs, { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { PassThrough } from "node:stream";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { randomUUID } from "node:crypto";
import { createUnifiedGateway } from "./unified_server.js";
import { askSessionDoor, projectStaging, projectStagingAction } from "./session_door.js";
import { createStagingPlane, STAGING_APPLY_SCRIPT, stagingApplySpec } from "./staging_plane.js";
import { retireLeaseCone, stagingAuthority } from "./tool_plane/broker.js";
import { brokerApprovalRecorderFromEnv, brokerRowsFromEnv } from "../broker/client.js";
import { startBrokerProcess } from "../broker/test_support.js";
import { pullInto, readFrames } from "../shared/project_tree.js";
import { selfApprovable, startApprover } from "../approver/server.js";
import { requestOnce } from "../approver/protocol.js";
import { createStagingStore } from "../shared/turn_staging.js";
import { proveRevocation } from "../shared/revocation_proof.js";

const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const PYTHON_BIN = ["python3", "python"].find((p) => spawnSync(p, ["-c", "print(1)"], { encoding: "utf8" }).stdout?.trim() === "1") ?? null;

/** `write FILE TEXT`, `read FILE`, and the apply program, in `cwd`. */
function run(command, cwd) {
  const cmd = command.replace(/^(ulimit [^;]*; )+/, "");
  const done = (code, stdout, stderr = "") => ({ code, stdout, stderr, stdoutRaw: stdout, stderrRaw: stderr, timedOut: false });
  const program = /^\S*python3 -I -S -B -c '([\s\S]*)' (\S+)$/.exec(cmd);
  if (program) {
    if (!PYTHON_BIN) return done(127, "", "no python here");
    const r = spawnSync(PYTHON_BIN, ["-I", "-S", "-B", "-c", program[1], program[2]], { cwd, encoding: "utf8" });
    return done(r.status ?? 1, r.stdout ?? "", r.stderr ?? "");
  }
  const [verb, file, ...rest] = cmd.split(" ");
  const path = join(cwd, file);
  if (verb === "write") {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, `${rest.join(" ")}\n`);
    return done(0, "");
  }
  if (verb === "remove") {
    rmSync(path, { force: true });
    return done(0, "");
  }
  if (verb === "read") return existsSync(path) ? done(0, readFileSync(path, "utf8")) : done(1, "", `${file}: missing`);
  return done(127, "", `unknown command ${verb}`);
}

/** A session-sandbox helper whose sandboxes keep their own copy of each lease. */
function emulatedHelper(stateRoot) {
  const disks = mkdtempSync(join(tmpdir(), "staging-vm-"));
  const calls = [];
  let n = 0;
  const create = async () => {
    const id = `sbx-${++n}`;
    const disk = join(disks, id);
    mkdirSync(disk);
    return {
      handle: { ...perCallPin, sandbox_id: id },
      // The microVM backend's name, so a high_assurance default (Windows) takes it too.
      bindInfo: () => ({ ...perCallPin, sandbox_id: id, backend: "openvmm", assurance: "high", boot_ms: 1, enforcing: true }),
      importPath: async (path) => {
        calls.push({ op: "import", path });
        cpSync(join(stateRoot, path), join(disk, path), { recursive: true, force: true });
      },
      exec: async ({ command, cwd, leaseId, policy }) => {
        calls.push({ op: "exec", cwd, command });
        return { ...perCallEvidence(leaseId, policy), ...await run(command, join(disk, cwd)) };
      },
      releaseLease: async (leaseId) => calls.push({ op: "release_lease", leaseId }),
      syncBack: async ({ path, keep }) => {
        calls.push({ op: "sync_back", path });
        const host = join(stateRoot, path);
        const fresh = `${host}.sync`;
        cpSync(join(disk, path), fresh, { recursive: true });
        for (const k of keep) {
          rmSync(join(fresh, k), { recursive: true, force: true });
          if (existsSync(join(host, k))) cpSync(join(host, k), join(fresh, k), { recursive: true });
        }
        rmSync(host, { recursive: true, force: true });
        renameSync(fresh, host);
        return { files: 1, bytes: 0, skipped: [] };
      },
      startService: async ({ serviceId, lease }) => ({ service_id: serviceId, lease, uid: 10100 }),
      stopService: async (serviceId) => calls.push({ op: "stop_service", serviceId }),
      close: async () => rmSync(disk, { recursive: true, force: true }),
    };
  };
  return { create, calls, cleanup: () => rmSync(disks, { recursive: true, force: true }) };
}

const CATALOG = {
  source: "test",
  schema_version: 3,
  rows: [
    { role_id: 0, label: "Investigation", description: "Read logs.", envelope: "ReadOnly", project: "local", approval: "allow", egress: [] },
    { role_id: 1, label: "Testing", description: "Run the tests.", envelope: "ExecuteLocal", project: "local", approval: "allow", egress: [] },
    { role_id: 2, label: "Development", description: "Change the code.", envelope: "ExecuteLocal", project: "publish", approval: "allow", egress: [] },
  ],
};

async function world(fn, { staging = true, sandbox = true, catalog = CATALOG, approver = false, brokerTest = null, perTurn = false, afterClose = null, door = false, extraEnv = {}, exec = async (command, ctx) => run(command, ctx.cwd), noul = { Investigation: 0.1, Testing: 0.9, Development: 0.95 } } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "uni-staging-"));
  const ipc = (name) => (process.platform === "win32" ? `\\\\.\\pipe\\gas-staging-${randomUUID().slice(0, 8)}-${name}` : join(dir, `${name}.sock`));
  const sockets = { gateway: ipc("gw"), admin: ipc("admin") };
  const admin = (msg) => requestOnce(sockets.admin, { approver: "bob", ...msg });
  const catalogPath = join(dir, "catalog.json");
  await writeFile(catalogPath, JSON.stringify(catalog));
  const broker = brokerTest ? await startBrokerProcess(brokerTest, { AXIS_CATALOG: catalogPath }, { approver: approver === "broker" }) : null;
  // approver: "broker" records each approval, and withdraws rows, on the broker's approver socket.
  const onBroker = approver === "broker" ? { APPROVER_BROKER_SOCKET: broker.env.BROKER_APPROVER_SOCKET } : null;
  const approverService = approver
    ? await startApprover({
        gatewaySocket: sockets.gateway, adminSocket: sockets.admin, timeoutS: 30, logPath: join(dir, "decisions.jsonl"),
        ...(onBroker ? { recordApproval: brokerApprovalRecorderFromEnv(onBroker), rowAuthority: brokerRowsFromEnv(onBroker) } : {}),
      })
    : null;
  const jev = join(dir, "jev.json");
  await writeFile(jev, JSON.stringify({ live: false, threshold: 0.7, questions: Object.fromEntries(Object.entries(noul).map(([k, v]) => [k, { noul: v }])) }));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-staging-1",
    AXIS_USER: "alice",
    AXIS_CATALOG: catalogPath,
    ...(broker ? { GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET } : {}),
    ...(perTurn ? { GAS_TURN_LEASE: "turn" } : {}),
    GAS_SELECTOR: "",
    AXIS_JEV_REPLAY: jev,
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GPU_TELEMETRY: "off",
    GATEWAY_MCP_TOKEN: "test-token",
    ...(door ? { GATEWAY_SESSION_DOOR: ipc("door"), GAS_LAYOUT: "user" } : {}),
    // "default" leaves GAS_TURN_STAGING unset, which the gateway reads as on.
    ...(staging === "default" ? {} : { GAS_TURN_STAGING: staging ? "on" : "off" }),
    ...(sandbox ? { SANDBOX_SOCKET: "/nonexistent/helper.sock" } : {}),
    ...(approver ? { APPROVER_GATEWAY_SOCKET: sockets.gateway } : {}),
    ...extraEnv,
  };
  const helper = emulatedHelper(env.AXIS_STATE_ROOT);
  const sessionDoor = { readPeer: () => ({ uid: 1001, gid: 1001, pid: 4242 }), lookupAccount: (uid) => ({ uid, name: "alice" }) };
  const gw = createUnifiedGateway({ env, ...(sandbox ? { createSandbox: helper.create } : { exec }), ...(door ? { sessionDoor } : {}) });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const client = new Client({ name: "staging-test", version: "0.1.0" });
  const call = async (name, args = {}) => (await client.callTool({ name, arguments: args })).content.map((b) => b.text).join("");
  const events = (name) => {
    const db = broker ? broker.db() : new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
    } finally {
      db.close();
    }
  };
  const headFile = (rel) => {
    const root = gw.identity.lineage.campaign_id || gw.identity.lineage.lease_id;
    const work = join(`${env.AXIS_STATE_ROOT}.staging`, root);
    const head = join(work, "head", "state.json");
    const f = existsSync(head) ? JSON.parse(readFileSync(head, "utf8")).files[rel] : null;
    return f ? readFileSync(join(work, "objects", f.sha256.slice(0, 2), f.sha256), "utf8") : null;
  };
  let completed = false;
  try {
    let token = env.GATEWAY_MCP_TOKEN;
    if (door) {
      await gw.door.listen();
      const started = await askSessionDoor(gw.door.path, { start: true });
      assert.equal(started.status, 200);
      token = started.body.token;
    }
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${gw.httpServer.address().port}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${token}` } },
      }),
    );
    await fn({ gw, client, call, events, headFile, helper, env, admin });
    completed = true;
  } finally {
    await client.close().catch(() => {});
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await approverService?.close();
    helper.cleanup();
    try {
      if (completed) await afterClose?.({ broker, env, headFile });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
}

const leaseOf = (gw, label) => gw.identity.catalogAdmit.authorities.find((a) => a.label === label)?.lease_id;

test("staging, on or left at its default, does not start under a catalog below schema_version 3, or none, in dev too; off, it does", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-staging-gate-"));
  try {
    const env = (catalog, staging) => {
      const path = join(dir, `catalog-${randomUUID().slice(0, 8)}.json`);
      if (catalog) writeFileSync(path, JSON.stringify(catalog));
      return {
        AUDIT_DB: join(dir, `${randomUUID().slice(0, 8)}.db`),
        GAS_POLICY_ENGINES: "none",
        AXIS_WORKSPACE: dir,
        AXIS_STATE_ROOT: join(dir, "state"),
        AXIS_SESSION: "uni-staging-gate",
        AXIS_USER: "alice",
        AXIS_CATALOG: path,
        GATEWAY_MCP_TOKEN: "test-token",
        ...(staging === undefined ? {} : { GAS_TURN_STAGING: staging }),
      };
    };
    const exec = async () => run("read nothing", dir);
    const { schema_version: _v, ...v1 } = CATALOG;
    for (const [why, catalog, at] of [["version 2", { ...CATALOG, schema_version: 2 }, 2], ["no schema_version", v1, 1]]) {
      for (const staging of ["on", undefined]) {
        assert.throws(
          () => createUnifiedGateway({ env: env(catalog, staging), exec }),
          new RegExp(`GAS_TURN_STAGING=on needs a catalog at schema_version 3, not ${at}: a GAS that reads schema_version ${at} ignores a row's project`),
          `${why}, staging ${staging ?? "left at its default"}`,
        );
      }
      const off = createUnifiedGateway({ env: env(catalog, "off"), exec });
      assert.ok(!off.projectDoor.staging, `${why}: staging off starts`);
      await off.close();
    }
    assert.throws(() => createUnifiedGateway({ env: env(null, "on"), exec }), /GAS_TURN_STAGING=on needs a catalog: a row's project decides/);
    for (const staging of ["on", undefined]) {
      const on = createUnifiedGateway({ env: env(CATALOG, staging), exec });
      assert.ok(on.projectDoor.staging, `at version 3 it starts, staging ${staging ?? "left at its default"}`);
      await on.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the apply program is one single-quoted argument", () => {
  assert.equal(STAGING_APPLY_SCRIPT.includes("'"), false);
  const spec = stagingApplySpec("inbox/staging/x-1", { writes: [], deletes: [] });
  assert.equal(spec.command.split("'").length, 3);
  assert.equal(spec.stagingApply, true);
  assert.equal(spec.admission.command, "gas staging apply inbox/staging/x-1");
});

test("sandbox: a publish row's change commits, an unnamed run goes to the local row and gets it through its inbox, and only release moves the head", { skip: !PYTHON_BIN && "no python" }, async () => {
  await world(async ({ gw, client, call, events, headFile, helper }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    const tools = (await client.listTools()).tools.map((t) => t.name);
    assert.ok(tools.includes("release") && tools.includes("adopt"));
    const dev = leaseOf(gw, "Development");
    const testing = leaseOf(gw, "Testing");
    assert.ok(dev && testing && dev !== testing);
    // Testing's lease is live in the sandbox from here on.
    assert.match(await call("run", { command: "read src/a.txt" }), /\[exit 1\]/);
    assert.equal(events("axis.toolcall").at(-1).lease_id, testing);

    const wrote = await call("run", { command: "write src/a.txt from dev", authority: "Development" });
    assert.match(wrote, /\[staging\] committed 1 file\(s\) under Development to this turn's staging/);
    assert.equal(headFile("src/a.txt"), null, "not on the head before a release");

    const read = await call("run", { command: "read src/a.txt" });
    // Testing reads nothing Development cannot, so its output comes back.
    assert.match(read, /^from dev\n/, "the local row's lease was brought up to the staging");
    assert.doesNotMatch(read, /output hidden|stdout_sha256/);
    const ran = events("axis.toolcall").at(-1);
    assert.equal(ran.lease_id, testing);
    assert.deepEqual(ran.route, { by: "routed", label: "Testing" });
    assert.deepEqual(ran.output, { to_model: "shown", by: "read_scope" }, "a local row's copy comes from the same head as the publish row's");
    const up = events("axis.staging.bring_up").find((e) => e.lease_id === testing && e.writes === 1);
    assert.equal(up.via, "inbox");
    assert.ok(helper.calls.some((c) => c.op === "exec" && / -I -S -B -c '.*' inbox\/staging\/\S+$/s.test(c.command)));
    const apply = events("axis.toolcall").find((e) => e.attributes["tool.name"] === "staging_apply");
    assert.equal(apply?.lease_id, testing, "the apply program ran as a call of that lease, on the ledger");

    assert.match(await call("run", { command: "write scratch.txt local only" }), /^(?![\s\S]*\[staging\])/, "a local row's new file stays in its lease");
    const undone = await call("run", { command: "write src/a.txt from testing" });
    assert.match(undone, /\[staging\] this call ran under a local row \(Testing\): its changes to 1 of the work's file\(s\) were undone \(src\/a\.txt\)/);
    assert.equal(events("axis.staging.undo").at(-1).via, "inbox");
    assert.equal(events("axis.staging.undo").at(-1).lease_id, testing);
    const reread = await call("run", { command: "read src/a.txt" });
    assert.match(reread, /^from dev\n/, "the undo wrote the staging's version back in the sandbox");

    const released = await call("release");
    assert.match(released, /^released: 1 file\(s\) are now the work's head \(generation 1\)/);
    assert.equal(headFile("src/a.txt"), "from dev\n");
    assert.equal(headFile("scratch.txt"), null);
    assert.match(await call("release"), /^nothing_to_release/);

    assert.equal(events("axis.staging.head").length, 1);
    assert.deepEqual(events("axis.staging.commit").map((e) => [e.lease_id, e.files]), [[dev, 1]]);
    const rel = events("axis.staging.release");
    assert.deepEqual(rel.map((e) => [e.outcome, e.generation, e.by]), [["released", 1, "agent"], ["nothing_to_release", 1, "agent"]]);
    assert.doesNotMatch(JSON.stringify(events("axis.staging.commit")), /src\/a\.txt/, "digests, never names");
  });
});

test("an unnamed write goes to the turn's one publish writer and commits; with two it is refused until it names a row", { skip: process.platform === "win32" && "the file tools' program needs Linux" }, async () => {
  await world(async ({ gw, client, call, events }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    const tools = (await client.listTools()).tools.map((t) => t.name);
    if (!tools.includes("write")) return;
    const wrote = await call("write", { file_path: "a.txt", content: "x" });
    assert.match(wrote, /\[staging\] committed 1 file\(s\) under Development to this turn's staging/);
    assert.equal(events("axis.toolcall").at(-1).lease_id, leaseOf(gw, "Development"));
  }, { sandbox: false });

  const PACKAGING = { role_id: 3, label: "Packaging", description: "Change the packaging.", envelope: "ExecuteLocal", project: "publish", approval: "allow", egress: [] };
  await world(async ({ gw, client, call }) => {
    await gw.classifyRequest(newTurn("fix the bug, repackage it and run the tests"));
    const tools = (await client.listTools()).tools.map((t) => t.name);
    if (!tools.includes("write")) return;
    assert.ok(leaseOf(gw, "Packaging") && leaseOf(gw, "Development"));
    const refused = await call("write", { file_path: "a.txt", content: "x" });
    assert.match(refused, /^\[blocked\] name_a_row: /);
    for (const label of ["Development", "Packaging", "Testing"]) assert.ok(refused.includes(label), label);
  }, { sandbox: false, catalog: { ...CATALOG, rows: [...CATALOG.rows, PACKAGING] }, noul: { Investigation: 0.1, Testing: 0.9, Development: 0.95, Packaging: 0.9 } });
});

test("host AXIS: a later turn carries on the unreleased staging, and release lands both turns' changes", async () => {
  await world(async ({ gw, call, events, headFile }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    assert.match(await call("run", { command: "write a.txt one", authority: "Development" }), /committed 1 file/);
    await gw.classifyRequest(newTurn("now fix the other bug and run the tests"));
    const read = await call("run", { command: "read a.txt", authority: "Development" });
    assert.match(read, /^one\n/, "the next turn reads the earlier turn's change");
    assert.match(await call("run", { command: "write b.txt two", authority: "Development" }), /committed 1 file/);
    assert.deepEqual(events("axis.staging.park"), []);
    assert.match(await call("release"), /^released: 2 file\(s\)/);
    assert.equal(headFile("a.txt"), "one\n");
    assert.equal(headFile("b.txt"), "two\n");
    assert.match(await call("adopt"), /^adopt_refused: this work has no parked staging/);
  }, { sandbox: false });
});

for (const sandbox of [true, false]) {
  test(`${sandbox ? "sandbox" : "host AXIS"}, with the broker: a lease taken back runs on the other lease's newer change, before and after a release`, { skip: !PYTHON_BIN && "no python" }, async (t) => {
    await world(async ({ gw, env, call, headFile }) => {
      const ask = (label) => writeFile(env.AXIS_JEV_REPLAY, JSON.stringify({ live: false, threshold: 0.7, questions: Object.fromEntries(CATALOG.rows.map((r) => [r.label, { noul: r.label === label ? 0.95 : 0.1 }])) }));
      const turnOf = async (label, words) => {
        await ask(label);
        await gw.classifyRequest(newTurn(words));
        return gw.identity.turnLeaseId;
      };
      const ran = async (command) => {
        const out = await gw.runTool(command);
        assert.equal(out.ran, true, out.mcpText);
        return out.mcpText;
      };
      const state = (id) => gw.sink.leases().get(id)?.state;
      const dev = await turnOf("Development", "fix the bug");
      await ran("write app.py one");
      const testing = await turnOf("Testing", "run the tests");
      assert.deepEqual([state(dev), testing === dev], ["ACTIVE", false]);
      const reads = async (text) => {
        const out = await ran("read app.py");
        assert.ok(out.includes(text) || out.includes(sha256(`${text}\n`)), out);
      };
      await reads("one");
      for (const n of ["two", "three"]) {
        assert.equal(await turnOf("Development", `fix it again, ${n}`), dev);
        await ran(`write app.py ${n}`);
        assert.equal(await turnOf("Testing", `rerun the tests, ${n}`), testing);
        await reads(n);
      }
      assert.match(await call("release"), /^released: 1 file/);
      assert.equal(headFile("app.py"), "three\n");
      assert.equal(await turnOf("Development", "one more fix"), dev);
      await reads("three");
      await ran("write app.py four");
      assert.match(await call("release"), /^released: 1 file/);
      assert.equal(await turnOf("Testing", "a last test run"), testing);
      await reads("four");
    }, { sandbox, brokerTest: t });
  });
}

for (const sandbox of [true, false]) {
  for (const stopped of ["the lease before", "the current lease"]) {
    test(`${sandbox ? "sandbox" : "host AXIS"}, with the broker: after a stop of ${stopped}, a discard lets the next message work, from what was released`, { skip: !PYTHON_BIN && "no python" }, async (t) => {
      await world(async ({ gw, env, call, headFile, events }) => {
        await gw.ensureSession();
        const root = gw.identity.lineage.campaign_id || gw.identity.lineage.lease_id;
        // What the developer brought in: one file no release names, and two that a release changes.
        for (const [rel, text] of [["notes.txt", "mine"], ["base.txt", "old"], ["gone.txt", "old"], [".gitignore", "local.cfg"], ["local.cfg", "kept"]]) {
          mkdirSync(join(env.AXIS_STATE_ROOT, root), { recursive: true });
          writeFileSync(join(env.AXIS_STATE_ROOT, root, rel), `${text}\n`);
        }
        const turnOf = async (words, label) => {
          await writeFile(env.AXIS_JEV_REPLAY, JSON.stringify({ live: false, threshold: 0.7, questions: Object.fromEntries(CATALOG.rows.map((r) => [r.label, { noul: r.label === label ? 0.95 : 0.1 }])) }));
          await gw.classifyRequest(newTurn(words));
          return gw.identity.turnLeaseId;
        };
        const reads = async (file, text) => {
          const out = await gw.runTool(`read ${file}`);
          assert.equal(out.ran, true, out.mcpText);
          if (text === null) assert.match(out.mcpText, /\[exit 1\]/, `${file} is gone`);
          else assert.ok(out.mcpText.includes(text) || out.mcpText.includes(sha256(`${text}\n`)), out.mcpText);
        };
        const blocked = async (reason, dependency) => {
          const out = await gw.runTool("read notes.txt");
          assert.deepEqual([out.ran, out.event.block_reason, out.event.dependency], [false, reason, dependency], out.mcpText);
          return out.mcpText;
        };
        const dev = await turnOf("fix the bug", "Development");
        await gw.runTool("write base.txt released");
        await gw.runTool("remove gone.txt");
        assert.match(await call("release"), /^released: 2 file/);
        await gw.runTool("write app.py bad");
        let held = dev;
        if (stopped === "the lease before") {
          held = await turnOf("run the tests", "Testing");
          await reads("app.py", "bad");
        }
        assert.ok(retireLeaseCone(gw.sink, dev).includes(dev));
        await gw.runTool("read notes.txt");
        // Without a discard the staging still holds the stopped work: a new lease, and still nothing runs.
        const next = await turnOf("run the tests again", "Testing");
        assert.notEqual(next, held);
        assert.match(await blocked("dependency_not_active", dev), /discards the staging .* sends the next message/);

        const { stagings } = await projectStaging(gw.door.path);
        assert.deepEqual(stagings.map((s) => s.id).length, 1);
        assert.equal((await projectStagingAction(gw.door.path, "discard", stagings[0].id)).outcome, "discarded");
        for (const label of ["Testing", "Investigation", "Development"]) {
          await turnOf(`carry on as ${label}`, label);
          await reads("app.py", null);
          await reads("base.txt", "released");
          await reads("gone.txt", null);
          await reads("notes.txt", "mine");
          await reads("local.cfg", "kept");
        }
        await gw.runTool("write app.py good");
        assert.match(await call("release"), /^released: 1 file/);
        assert.equal(headFile("app.py"), "good\n");
        const over = events("axis.workspace_seed").filter((e) => e.stopped_source);
        assert.deepEqual(over.map((e) => [e.source_lease_id, e.stopped_source, e.refused, e.head_advanced]), [[root, held, null, true]], "one new start, and later leases follow from it");
      }, { sandbox, brokerTest: t, door: true });
    });
  }
}

test("sandbox, with the broker: an open service ends when the work its lease holds is stopped, and when its turn's lease is set aside", { skip: !PYTHON_BIN && "no python" }, async (t) => {
  const catalog = { ...CATALOG, rows: CATALOG.rows.map((r) => (r.label === "Testing" ? { ...r, egress: [{ audience: "services", scopes: [] }] } : r)) };
  await world(async ({ gw, env, call, events, admin, helper }) => {
    const turnOf = async (words, label) => {
      await writeFile(env.AXIS_JEV_REPLAY, JSON.stringify({ live: false, threshold: 0.7, questions: Object.fromEntries(catalog.rows.map((r) => [r.label, { noul: r.label === label ? 0.95 : 0.1 }])) }));
      await gw.classifyRequest(newTurn(words));
      return gw.identity.turnLeaseId;
    };
    const until = async (what, ms = 10_000) => {
      for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 25))) {
        const got = await what();
        if (got) return got;
      }
      return null;
    };
    const open = async () => {
      const answer = call("open_service", { service_id: "web", command: "serve" });
      const asked = await until(async () => (await admin({ op: "list" })).pending.find((p) => p.kind === "service"));
      assert.ok(asked, "the approver is asked");
      assert.equal((await admin({ op: "approve", approval_id: asked.approval_id })).type, "ok");
      assert.match(await answer, /^Service web is running/);
    };
    const closed = () => events("axis.service_close").map((e) => [e.service.lease_id, e.service.reason]);
    const dev = await turnOf("fix the bug", "Development");
    await gw.runTool("write app.py one");
    const testing = await turnOf("run the tests", "Testing");
    await open();
    await turnOf("fix it again", "Development");
    assert.ok(await until(() => closed().length === 1, 2000), "at once, before any call of the new turn");
    assert.deepEqual(closed(), [[testing, "lease_released:set_aside"]]);

    assert.equal(await turnOf("run the tests again", "Testing"), testing);
    assert.equal(closed().length, 1);
    await open();
    assert.ok(retireLeaseCone(gw.sink, dev).includes(dev));
    assert.equal(gw.sink.leases().get(testing).state, "ACTIVE");
    assert.ok(await until(() => closed().length === 2), "at the service's next check");
    assert.deepEqual(closed()[1], [testing, "lease_ended"]);
    assert.equal(helper.calls.filter((c) => c.op === "stop_service").length, 2);
  }, { brokerTest: t, door: true, approver: true, catalog, extraEnv: { GAS_SERVICE_PORTS: "on" } });
});

test("sandbox, with the broker: an open service ends when the catalog row of its lease is withdrawn, though the lease stays ACTIVE", async (t) => {
  const catalog = { ...CATALOG, rows: CATALOG.rows.map((r) => (r.label === "Testing" ? { ...r, egress: [{ audience: "services", scopes: [] }] } : r)) };
  await world(async ({ gw, call, events, admin, helper }) => {
    const until = async (what, ms = 10_000) => {
      for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 25))) {
        const got = await what();
        if (got) return got;
      }
      return null;
    };
    await gw.classifyRequest(newTurn("run the tests"));
    const lease = gw.identity.turnLeaseId;
    assert.equal((await gw.runTool("write app.py one")).ran, true);
    const answer = call("open_service", { service_id: "web", command: "serve" });
    const asked = await until(async () => (await admin({ op: "list" })).pending.find((p) => p.kind === "service"));
    assert.equal((await admin({ op: "approve", approval_id: asked.approval_id })).type, "ok");
    assert.match(await answer, /^Service web is running/);
    assert.equal((await admin({ op: "withdraw_row", label: "Testing", reason: "credential leak suspected" })).type, "row_withdrawn");
    assert.equal(gw.sink.leases().get(lease).state, "ACTIVE");
    const closed = () => events("axis.service_close");
    assert.ok(await until(() => closed().length), "at the service's next check");
    assert.deepEqual([closed()[0].service.lease_id, closed()[0].service.reason], [lease, "lease_ended"]);
    assert.equal(helper.calls.filter((c) => c.op === "stop_service").length, 1);
  }, { brokerTest: t, door: true, approver: "broker", catalog, noul: { Investigation: 0.1, Testing: 0.95, Development: 0.1 }, extraEnv: { GAS_SERVICE_PORTS: "on" } });
});

test("host AXIS: once the work is revoked, the agent's release is refused and the head does not move", async () => {
  await world(async ({ gw, call, events, headFile }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    assert.match(await call("run", { command: "write a.txt one", authority: "Development" }), /committed 1 file/);
    retireLeaseCone(gw.sink, gw.identity.lineage.campaign_id || gw.identity.lineage.lease_id);
    assert.match(await call("release"), /^release_refused: lease_revoked: /);
    assert.equal(headFile("a.txt"), null);
    assert.deepEqual(events("axis.staging.release_refused").map((e) => [e.by, e.reason]), [["agent", "lease_revoked"]]);
    assert.deepEqual(events("axis.staging.release"), []);
  }, { sandbox: false });
});

for (const stopFirst of [true, false]) {
  test(`broker: ${stopFirst ? "stop" : "release"} wins when the source stops during publication`, async (t) => {
    await world(async ({ gw, call, events, headFile, env }) => {
      await gw.classifyRequest(newTurn("fix the bug and run the tests"));
      await call("run", { command: "write a.txt base", authority: "Development" });
      assert.match(await call("release"), /^released: 1 file/);
      const source = leaseOf(gw, "Testing");
      const backup = /backup (b[0-9a-z-]+)/.exec(await call("run", { command: "write a.txt restored", authority: "Testing" }))[1];
      assert.match(await call("restore", { backup }), /^restored:/);
      // No sleeps: stop through the actual broker immediately before or
      // after it orders this exact version, while the gateway holds the lock.
      const remote = gw.sink.brokerRemote;
      const authorize = remote.stagingAuthority?.bind(remote);
      const observed = [];
      remote.stagingAuthority = (args) => {
        if (!args.fence) return authorize(args);
        const lock = join(`${env.AXIS_STATE_ROOT}.staging`, args.work, "lock");
        observed.push({ locked: existsSync(lock), old: headFile("a.txt"), ...args.fence });
        if (stopFirst) retireLeaseCone(gw.sink, source);
        const result = authorize(args);
        if (!stopFirst) retireLeaseCone(gw.sink, source);
        return result;
      };
      const result = await call("release");
      assert.equal(observed.length, 1, result);
      assert.deepEqual([observed[0].locked, observed[0].old, observed[0].generation], [true, "base\n", 2]);
      assert.match(result, stopFirst ? /^release_refused: lease_revoked/ : /^released: 1 file/);
      assert.equal(headFile("a.txt"), stopFirst ? "base\n" : "restored\n");
      const fences = events("axis.staging.fence");
      assert.equal(fences.length, stopFirst ? 1 : 2);
      assert.doesNotMatch(JSON.stringify(fences), /a\.txt|restored/);
      if (!stopFirst) {
        assert.equal(fences[1].digest, observed[0].digest);
        assert.ok(fences[1].sources.includes(source));
      }
    }, { sandbox: false, brokerTest: t });
  });
}

test("restore can recover an earlier turn's backup only until an explicit source stop", async () => {
  await world(async ({ gw, call, headFile }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    await call("run", { command: "write a.txt base", authority: "Development" });
    assert.match(await call("release"), /^released:/);
    const source = leaseOf(gw, "Testing");
    const backup = /backup (b[0-9a-z-]+)/.exec(await call("run", { command: "write a.txt restore", authority: "Testing" }))[1];
    await gw.classifyRequest(newTurn("now fix the other bug and run the tests"));
    assert.equal(gw.sink.leases().endedWithTurn(source), true, "the earlier source actually retired");
    assert.match(await call("restore", { backup }), /^restored:/);
    retireLeaseCone(gw.sink, source);
    assert.match(await call("restore", { backup }), /^restore_refused: lease_revoked/);
    assert.match(await call("release"), /^release_refused: lease_revoked/);
    assert.equal(headFile("a.txt"), "base\n");
  }, { sandbox: false, perTurn: true });
});

test("the next turn releasing an ended turn's version is no violation of that turn's revoke", async () => {
  await world(async ({ gw, call, headFile, env }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    await call("run", { command: "write a.txt base", authority: "Development" });
    assert.match(await call("release"), /^released:/);
    const source = leaseOf(gw, "Testing");
    const backup = /backup (b[0-9a-z-]+)/.exec(await call("run", { command: "write a.txt later", authority: "Testing" }))[1];
    await gw.classifyRequest(newTurn("now fix the other bug and run the tests"));
    assert.equal(gw.sink.leases().endedWithTurn(source), true);
    assert.match(await call("restore", { backup }), /^restored:/);
    assert.match(await call("release"), /^released:/);
    assert.equal(headFile("a.txt"), "later\n");
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      const { effects, problems } = proveRevocation(db, { lease_id: source });
      assert.deepEqual([problems, effects.violations, effects.turn_releases.length], [[], [], 1], JSON.stringify(effects));
    } finally {
      db.close();
    }
  }, { sandbox: false, perTurn: true });
});

test("an ordinary session close leaves a restored sibling's versions releasable by the developer", async (t) => {
  let work;
  await world(async ({ gw, call }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    await call("run", { command: "write a.txt base", authority: "Development" });
    work = gw.identity.lineage.campaign_id || gw.identity.lineage.lease_id;
    assert.match(await call("release"), /^released:/);
    const backup = /backup (b[0-9a-z-]+)/.exec(await call("run", { command: "write a.txt recovered", authority: "Testing" }))[1];
    assert.match(await call("restore", { backup }), /^restored:/);
  }, {
    sandbox: false, brokerTest: t,
    afterClose: async ({ broker, env, headFile }) => {
      const sink = broker.ledger();
      const next = createStagingPlane({
        stateRoot: env.AXIS_STATE_ROOT, session: "next", workRoot: () => work, currentTurn: () => 1,
        authority: (args) => stagingAuthority(sink, args),
      });
      const [parked] = next.status().stagings;
      assert.ok(parked.parked);
      assert.equal((await next.releaseById(parked.id)).outcome, "released");
      assert.equal(headFile("a.txt"), "recovered\n");
    },
  });
});

/** The developer's checkout, pulled from the staged head the way a pull does. */
async function pullCheckout(gw, checkout) {
  const head = await gw.projectDoor.manifest();
  return pullInto({
    checkout,
    remote: head.files,
    baseline: {},
    fetch: async (rels, onFile, onGone) => {
      const frames = new PassThrough();
      const writing = gw.projectDoor.send(rels, frames, { generation: head.generation }).then(() => frames.end());
      await readFrames(frames, { onFile, onGone });
      await writing;
    },
  });
}

test("GAS_TURN_STAGING left unset: a write reaches the checkout only through a release, and a held release only once an approver approves it", async () => {
  await world(async ({ gw, call, env }) => {
    assert.equal(Object.hasOwn(env, "GAS_TURN_STAGING"), false);
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    assert.match(await call("run", { command: "write a.txt from dev", authority: "Development" }), /committed 1 file/);
    const early = join(env.AXIS_WORKSPACE, "checkout-early");
    mkdirSync(early);
    assert.equal((await gw.projectDoor.manifest()).files["a.txt"], undefined, "the head does not have it yet");
    assert.deepEqual((await pullCheckout(gw, early)).written, []);

    assert.match(await call("release"), /^released: 1 file/);
    const checkout = join(env.AXIS_WORKSPACE, "checkout");
    mkdirSync(checkout);
    const landed = await pullCheckout(gw, checkout);
    assert.deepEqual(landed.written, ["a.txt"]);
    assert.equal(readFileSync(join(checkout, "a.txt"), "utf8"), "from dev\n");
  }, { sandbox: false, staging: "default" });

  await world(async ({ gw, call, env, admin }) => {
    assert.equal(Object.hasOwn(env, "GAS_TURN_STAGING"), false);
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    const held = await admin({ op: "hold", session: env.AXIS_SESSION, reason: "suspected exfiltration" });
    assert.equal(held.outcome, "held");
    assert.match(await call("run", { command: "write a.txt from dev", authority: "Development" }), /committed 1 file/);
    const waiting = await call("release");
    assert.match(waiting, /^awaiting_approval:/);
    const early = join(env.AXIS_WORKSPACE, "checkout-held");
    mkdirSync(early);
    assert.equal((await gw.projectDoor.manifest()).files["a.txt"], undefined);
    assert.deepEqual((await pullCheckout(gw, early)).written, []);

    const id = /approval ([0-9a-f-]+)/.exec(waiting)[1];
    const shown = (await admin({ op: "show", approval_id: id })).approval;
    assert.equal((await admin({ op: "approve", approval_id: id, plan_digest: shown.changes.digest })).type, "ok");
    await gw.approvalsSettled();
    const checkout = join(env.AXIS_WORKSPACE, "checkout");
    mkdirSync(checkout);
    const landed = await pullCheckout(gw, checkout);
    assert.deepEqual(landed.written, ["a.txt"]);
    assert.equal(readFileSync(join(checkout, "a.txt"), "utf8"), "from dev\n");
  }, { sandbox: false, staging: "default", approver: true });
});

test("host AXIS: a local row's write is undone and kept; restore puts it in under the publish row, and release lands it", async () => {
  await world(async ({ gw, call, events, headFile }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    const dev = leaseOf(gw, "Development");
    await call("run", { command: "write a.txt base", authority: "Development" });
    assert.match(await call("release"), /^released: 1 file/);
    const out = await call("run", { command: "write a.txt from testing", authority: "Testing" });
    assert.match(out, /were undone \(a\.txt\)/);
    const id = /backup (b[0-9a-z-]+)/.exec(out)[1];
    assert.match(out, new RegExp(`restore\\(backup="${id}", authority="Development"\\)`));
    assert.equal(events("axis.staging.undo").at(-1).via, "host");

    assert.match(await call("restore", { backup: id, authority: "Testing" }), /^restore_refused: not_a_publish_row/);
    assert.match(await call("restore", { backup: id, authority: "Nope" }), /^restore_refused: unknown_row/);
    assert.match(await call("restore", { backup: "bnone" }), /^restore_refused: no backup bnone/);
    assert.match(await call("restore", { backup: id }), /^restored: backup \S+ is in this turn's staging under Development: 1 file\(s\): a\.txt/);
    assert.match(await call("release"), /^released: 1 file\(s\) are now the work's head \(generation 2\)/);
    assert.equal(headFile("a.txt"), "from testing\n");
    assert.equal(events("axis.staging.restore").at(-1).lease_id, dev);
    assert.doesNotMatch(JSON.stringify(events("axis.staging.undo")), /a\.txt/, "digests, never names");
  }, { sandbox: false });
});

const TAINT = {
  taint_id: "t-web",
  generation: 1,
  since_turn: 1,
  reasons: ["outside_source"],
  tools: ["web_fetch"],
  rule_ids: [],
  digests: [],
  evidence: [],
  cleared: null,
};

test("host AXIS: a staging changed under taint is released only once an approver approves its diff by digest; the agent is told", async () => {
  await world(async ({ gw, call, events, headFile, admin }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    assert.match(await call("run", { command: "write a.txt clean", authority: "Development" }), /committed 1 file/);
    gw.identity.taint = { ...TAINT };
    assert.match(await call("run", { command: "write b.txt from the page", authority: "Development" }), /committed 1 file/);
    gw.identity.taint = null;

    const held = await call("release");
    assert.match(held, /^awaiting_approval: this staging was changed while the session had read outside content, so this release of 2 file\(s\) waits for the developer or an approver \(approval (\S+)\)/);
    const id = /approval ([0-9a-f-]+)\)/.exec(held)[1];
    assert.equal(headFile("b.txt"), null);
    assert.match(await call("release"), new RegExp(`approval ${id}`), "the same approval while it waits");

    const listed = (await admin({ op: "list" })).pending.find((p) => p.approval_id === id);
    assert.deepEqual([listed.kind, listed.release.marked, listed.release.by, listed.changes.digest], ["release", true, "agent", undefined], "a list gives no digest");
    assert.equal(listed.taint.taint_id, "t-web", "the approver is shown where the mark came from");
    const shown = (await admin({ op: "show", approval_id: id })).approval;
    assert.deepEqual(shown.changes.counts, { added: 2, modified: 0, deleted: 0 });
    assert.match(shown.changes.diff, /\+from the page/);
    const files = (await admin({ op: "files", approval_id: id })).pending;
    assert.deepEqual(files.map((f) => f.path), ["a.txt", "b.txt"]);
    assert.match((await admin({ op: "approve", approval_id: id })).error, /a held release is approved by the digest of its changes/);
    assert.match((await admin({ op: "approve", approval_id: id, plan_digest: shown.changes.digest, clear_taint: { reason: "read the page, it is fine" } })).error, /this is a held release/);
    assert.equal((await admin({ op: "approve", approval_id: id, plan_digest: shown.changes.digest })).type, "ok");
    await gw.approvalsSettled();

    assert.equal(headFile("b.txt"), "from the page\n");
    assert.match(await call("run", { command: "read a.txt", authority: "Development" }), /\[staging\] the approver bob approved release \S+: 2 file\(s\) are now the work's head \(generation 1\)/);
    const pending = events("axis.approval.pending").find((e) => e.approval.approval_id === id).approval;
    assert.equal(pending.kind, "release");
    assert.equal(pending.changes.files, undefined, "the ledger keeps digests and counts");
    assert.doesNotMatch(JSON.stringify(pending), /b\.txt/);
    const decided = events("axis.approval.decided").find((e) => e.approval.approval_id === id).approval;
    assert.deepEqual([decided.kind, decided.outcome, decided.generation, decided.changes_digest], ["release", "released", 1, shown.changes.digest]);
    const rel = events("axis.staging.release").at(-1);
    assert.deepEqual([rel.approval_id, rel.approved_by, rel.cleared_mark, rel.attribution.listed.length], [id, "bob", true, 2]);
    assert.equal(events("axis.staging.release_held").length, 1);
    assert.deepEqual(new Set(rel.attribution.listed.map((a) => a.commit)), new Set(events("axis.staging.commit").map((e) => e.commit_id)));
  }, { sandbox: false, approver: true });
});

test("host AXIS: under dev, an approved release clears the session's taint, so the developer can pull what it released", async () => {
  await world(async ({ gw, call, events, headFile, admin }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    gw.identity.taint = { ...TAINT };
    assert.match(await call("run", { command: "write a.txt from the page", authority: "Development" }), /committed 1 file/);
    assert.match(gw.pullTainted() ?? "", /changed the work's files after it read outside content/, "a pull is refused before");

    const id = /approval ([0-9a-f-]+)\)/.exec(await call("release"))[1];
    const shown = (await admin({ op: "show", approval_id: id })).approval;
    assert.equal((await admin({ op: "approve", approval_id: id, plan_digest: shown.changes.digest })).type, "ok");
    await gw.approvalsSettled();

    assert.equal(headFile("a.txt"), "from the page\n");
    assert.equal(gw.pullTainted(), null, "the released files can be pulled");
    assert.deepEqual([gw.identity.taint.cleared.by, gw.identity.taint.cleared.approval_id], ["bob", id]);
    assert.match(gw.identity.taint.cleared.reason, new RegExp(`GAS_PROFILE=dev: release ${id} approved by its changes' digest ${shown.changes.digest}`));
    assert.equal(events("axis.staging.release").at(-1).cleared_taint, true);
    assert.equal(events("axis.taint").at(-1).taint.cleared?.approval_id, id, "the clear is on the ledger, as --clear-taint's is");
    assert.match(await call("run", { command: "read a.txt", authority: "Development" }), /That also cleared the session's taint/);
  }, { sandbox: false, approver: true });
});

test("host AXIS: a denied release clears nothing", async () => {
  await world(async ({ gw, call, events, admin }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    gw.identity.taint = { ...TAINT };
    assert.match(await call("run", { command: "write a.txt from the page", authority: "Development" }), /committed 1 file/);
    const id = /approval ([0-9a-f-]+)\)/.exec(await call("release"))[1];
    assert.equal((await admin({ op: "deny", approval_id: id, reason: "no" })).type, "ok");
    await gw.approvalsSettled();
    assert.equal(gw.identity.taint.cleared, null);
    assert.notEqual(gw.pullTainted(), null);
    assert.equal(events("axis.staging.release_refused").at(-1).cleared_taint, undefined);
  }, { sandbox: false, approver: true });
});

test("host AXIS: a held release names the rows that committed into it, and under production a row that says approver: approvers keeps it from the developer", async () => {
  const rows = (approver) => ({
    ...CATALOG,
    rows: CATALOG.rows.map((r) => (r.label === "Development" && approver ? { ...r, approver } : r)),
  });
  for (const [approver, rule, self] of [[undefined, null, true], ["self", "self", true], ["approvers", "approvers", "row_approvers"]]) {
    await world(async ({ gw, call, admin }) => {
      await gw.classifyRequest(newTurn("fix the bug and run the tests"));
      gw.identity.taint = { ...TAINT };
      assert.match(await call("run", { command: "write a.txt from the page", authority: "Development" }), /committed 1 file/);
      const id = /approval ([0-9a-f-]+)\)/.exec(await call("release"))[1];
      const shown = (await admin({ op: "show", approval_id: id })).approval;
      assert.deepEqual([shown.release.rows, shown.approver_rule], [["Development"], rule], String(approver));
      assert.equal(selfApprovable(shown, "off", "production") ?? true, self, String(approver));
      assert.equal(selfApprovable(shown, "off", "dev"), null, `${approver}: under dev, the developer's`);
    }, { sandbox: false, approver: true, catalog: rows(approver) });
  }
});

test("C2: a stale developer approval cannot publish or clear a newer taint generation on identical bytes", async () => {
  await world(async ({ gw, call, headFile, events }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    gw.identity.taint = { ...TAINT, generation: 1 };
    assert.match(await call("run", { command: "write a.txt same bytes", authority: "Development" }), /committed 1 file/);
    const door = gw.projectDoor.staging;
    assert.match(await call("release"), /^awaiting_approval:/);
    const id = door.status().stagings[0].id;
    const shown = door.showRelease(id);
    gw.identity.taint = { ...gw.identity.taint, generation: 2 };
    assert.match(await call("release"), /^awaiting_approval:/);
    const again = door.showRelease(id);
    assert.notEqual(again.approval_id, shown.approval_id);
    assert.equal(again.diff, shown.diff);
    const approve = (digest) => door.decideRelease(id, { decision: "approved", digest, by: "alice" });
    assert.equal(approve(shown.digest).outcome, "wrong_digest");
    assert.equal(headFile("a.txt"), null);
    assert.equal(door.status().generation, 0);
    assert.equal(gw.identity.taint.generation, 2);
    assert.notEqual(gw.pullTainted(), null);
    assert.equal(events("axis.staging.release").length, 0);
    assert.equal(approve(again.digest).outcome, "released");
    assert.equal(headFile("a.txt"), "same bytes\n");
    assert.equal(gw.pullTainted(), null);
  }, { sandbox: false });
});

test("host AXIS: under dev, without an approver, a tainted release waits for the developer at the door, who approves it by digest and can then pull it", async () => {
  await world(async ({ gw, call, headFile }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    gw.identity.taint = { ...TAINT };
    assert.match(await call("run", { command: "write a.txt from the page", authority: "Development" }), /committed 1 file/);
    const held = await call("release");
    const id = gw.projectDoor.staging.status().stagings[0].id;
    assert.match(held, new RegExp(`^awaiting_approval: .*session_door\\.mjs project show ${id}, then project approve ${id} DIGEST`));
    assert.equal(headFile("a.txt"), null);
    assert.notEqual(gw.pullTainted(), null);

    const shown = gw.projectDoor.staging.showRelease(id);
    assert.deepEqual(shown.files, ["a.txt"]);
    const r = gw.projectDoor.staging.decideRelease(id, { decision: "approved", digest: shown.digest, by: "alice" });
    assert.deepEqual([r.outcome, r.cleared_taint], ["released", true]);
    assert.equal(headFile("a.txt"), "from the page\n");
    assert.equal(gw.pullTainted(), null, "the developer can pull it");
    assert.match(await call("run", { command: "read a.txt", authority: "Development" }), /\[staging\] the developer alice approved release/);
  }, { sandbox: false });
});

/** A world whose catalog leaves a tainted release to GAS's own checks, with a
 *  DefenseClaw that answers `dc.action` and keeps what it was given. */
async function withAutoRelease(fn, { approver = false } = {}) {
  const dc = { action: "allow", screened: [] };
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      if (req.method !== "POST" || req.url !== "/api/v1/inspect/tool") return res.writeHead(404).end();
      dc.screened.push(body);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ action: dc.action, raw_action: dc.action, severity: dc.action === "allow" ? "NONE" : "HIGH", mode: "action" }));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const tokens = mkdtempSync(join(tmpdir(), "dc-token-"));
  writeFileSync(join(tokens, "token"), randomUUID(), { mode: 0o600 });
  try {
    await world((w) => fn({ ...w, dc }), {
      sandbox: false,
      approver,
      catalog: { ...CATALOG, tainted_exits: { release: "auto_check" } },
      extraEnv: { DEFENSECLAW_CONSULT: "enforce", DEFENSECLAW_SESSION: "off", DEFENSECLAW_URL: `http://127.0.0.1:${server.address().port}`, DEFENSECLAW_TOKEN_FILE: join(tokens, "token") },
    });
  } finally {
    await new Promise((r) => server.close(r));
    rmSync(tokens, { recursive: true, force: true });
  }
}

test("tainted_exits release auto_check: a tainted release DefenseClaw and the publish scan pass lands in the call and keeps the taint; one they do not waits for the developer", async () => {
  await withAutoRelease(async ({ gw, call, headFile, events, dc }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    gw.identity.taint = { ...TAINT };
    assert.match(await call("run", { command: "write a.txt from the page", authority: "Development" }), /committed 1 file/);
    const before = dc.screened.length;
    assert.doesNotMatch(await call("release"), /awaiting_approval/);
    assert.ok(dc.screened.slice(before).some((b) => b.includes("from the page")), "DefenseClaw read what the release adds");
    assert.equal(headFile("a.txt"), "from the page\n");
    assert.notEqual(gw.pullTainted(), null, "the taint stays: a release is not a pull");
    const landed = events("axis.staging.release").at(-1);
    assert.deepEqual([landed.auto_check?.pass, landed.auto_check?.files], [true, 1]);
    await assert.rejects(gw.projectDoor.manifest(), (e) => e.code === "work_tainted" && !/automatic check/.test(e.message), "a pull is left to a person");
    const reviewed = await gw.projectDoor.manifest({ purpose: "review" });
    assert.equal(reviewed.files["a.txt"]?.size, "from the page\n".length, "a review into a new directory is checked unattended");
    assert.throws(() => gw.projectDoor.outReady({ generation: reviewed.generation }), (e) => e.code === "work_tainted", "its pass is no pass for a pull");

    assert.match(await call("run", { command: "write b.txt from the page", authority: "Development" }), /committed 1 file/);
    dc.action = "block";
    assert.match(await call("release"), /^awaiting_approval:/);
    assert.equal(headFile("b.txt"), null);
    assert.equal(events("axis.staging.release_held").at(-1).auto_check?.pass, false);

    // The developer is shown a.txt too: no person saw it reach the head.
    const door = gw.projectDoor.staging;
    const id = door.status().stagings.find((s) => s.files.includes("b.txt")).id;
    const shown = door.showRelease(id);
    assert.deepEqual([shown.files, shown.base_generation], [["a.txt", "b.txt"], 0]);
    assert.match(shown.text, /since generation 0, the head as a person last approved it/);
    const r = door.decideRelease(id, { decision: "approved", digest: shown.digest, by: "alice" });
    assert.deepEqual([r.outcome, r.cleared_taint], ["released", true]);
    assert.equal(gw.pullTainted(), null, "approved having seen both, the developer can pull them");
  });
});

test("tainted_exits release auto_check, with an approver: the approver is shown what the automatic check let onto the head too, and approves both by one digest", async () => {
  await withAutoRelease(async ({ gw, call, headFile, events, admin, dc }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    gw.identity.taint = { ...TAINT };
    assert.match(await call("run", { command: "write a.txt from the page", authority: "Development" }), /committed 1 file/);
    assert.doesNotMatch(await call("release"), /awaiting_approval/);
    assert.match(await call("run", { command: "write b.txt from the page", authority: "Development" }), /committed 1 file/);
    dc.action = "block";
    const id = /approval ([0-9a-f-]+)\)/.exec(await call("release"))[1];

    const shown = (await admin({ op: "show", approval_id: id })).approval;
    assert.deepEqual([shown.changes.files.map((f) => f.path), shown.changes.base_generation], [["a.txt", "b.txt"], 0]);
    assert.match(shown.changes.diff, /a\.txt[\s\S]*b\.txt/);
    const files = (await admin({ op: "files", approval_id: id })).pending;
    assert.deepEqual(files.map((f) => f.path), ["a.txt", "b.txt"], "each file's whole diff can be read");
    assert.equal(events("axis.staging.release_held").at(-1).changes_digest, shown.changes.digest);
    assert.equal(events("axis.approval.pending").at(-1).approval.changes.base_generation, 0);

    assert.equal((await admin({ op: "approve", approval_id: id, plan_digest: shown.changes.digest })).type, "ok");
    await gw.approvalsSettled();
    assert.equal(headFile("b.txt"), "from the page\n");
    const landed = events("axis.staging.release").at(-1);
    assert.deepEqual([landed.changes_digest, landed.cleared_taint], [shown.changes.digest, true]);
    assert.equal(gw.pullTainted(), null, "approved having seen both, the developer can pull them");
  }, { approver: true });
});

test("tainted_exits release auto_check, with an approver: a held release that only undoes an automatic one is shown by itself, and can be approved", async () => {
  await withAutoRelease(async ({ gw, call, headFile, admin, env }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    gw.identity.taint = { ...TAINT };
    assert.match(await call("run", { command: "write a.txt from the page", authority: "Development" }), /committed 1 file/);
    assert.doesNotMatch(await call("release"), /awaiting_approval/);
    await admin({ op: "hold", session: env.AXIS_SESSION, reason: "look first" });
    assert.match(await call("run", { command: "remove a.txt", authority: "Development" }), /committed 1 file/);
    const id = /approval ([0-9a-f-]+)\)/.exec(await call("release"))[1];
    const shown = (await admin({ op: "show", approval_id: id })).approval;
    assert.deepEqual([shown.changes.counts, shown.changes.base_generation], [{ added: 0, modified: 0, deleted: 1 }, null]);
    assert.equal((await admin({ op: "approve", approval_id: id, plan_digest: shown.changes.digest })).type, "ok");
    await gw.approvalsSettled();
    assert.equal(headFile("a.txt"), null);
  }, { approver: true });
});

async function withClippedDoor(fn) {
  const files = ["a.txt", "b.txt", "c.txt"];
  const contents = (file) => Array.from({ length: 12000 }, (_, i) => `${file} line ${i}\n`).join("");
  const exec = async (_command, { cwd }) => {
    for (const file of files) writeFileSync(join(cwd, file), contents(file));
    return { code: 0, stdout: "", stdoutRaw: "", stderr: "", stderrRaw: "", timedOut: false };
  };
  await world(async ({ gw, call, headFile }) => {
    await gw.classifyRequest(newTurn("update the notes"));
    gw.identity.taint = { ...TAINT };
    assert.match(await call("run", { command: "generate notes", authority: "Development" }), /committed 3 file/);
    assert.match(await call("release"), /^awaiting_approval:/);
    const door = gw.door.path;
    const id = gw.projectDoor.staging.status().stagings[0].id;
    const shown = await projectStagingAction(door, "show", id);
    assert.equal(shown.clipped, true);
    assert.deepEqual(shown.files, files);
    assert.doesNotMatch(shown.diff, /c\.txt line 11999/);
    const cli = (action, ...args) => promisify(execFile)(process.execPath, [
      fileURLToPath(new URL("../scripts/session_door.mjs", import.meta.url)), "project", action, id, ...args, "--door", door,
    ], { maxBuffer: 4 << 20 });
    await fn({ gw, call, headFile, cli, id, door, shown, files, contents });
  }, { sandbox: false, door: true, exec });
}

for (const mode of ["--file", "--all"]) {
  test(`I5: session CLI ${mode} reads whole clipped changes through the actual gateway`, async () => {
    await withClippedDoor(async ({ cli, shown, files, contents, headFile }) => {
      const all = mode === "--all";
      const { stdout, stderr } = await cli("show", ...(all ? [mode] : [mode, "c.txt"]));
      const result = JSON.parse(stdout);
      assert.deepEqual([result.approval_id, result.digest], [shown.approval_id, shown.digest]);
      for (const file of all ? files : ["c.txt"]) {
        const lines = stderr.split("\n").filter((line) => line.startsWith(`+${file} line `));
        assert.equal(lines.length, 12000, `${file}: every line`);
        assert.equal(`${lines.map((line) => line.slice(1)).join("\n")}\n`, contents(file));
      }
      if (all) {
        assert.ok(stderr.includes(`project approve ${shown.staging_id} ${shown.digest}`));
        assert.equal(JSON.parse((await cli("approve", result.digest)).stdout).outcome, "released");
        assert.equal(headFile("c.txt"), contents("c.txt"));
      } else {
        assert.equal(result.file.path, "c.txt");
        assert.equal(stderr.includes("+a.txt line"), false);
        assert.equal(JSON.parse((await cli("deny", result.digest)).stdout).outcome, "denied");
        assert.equal(headFile("c.txt"), null);
      }
    });
  });
}

test("I5: real door refuses an old page pin after same-delta replacement", async () => {
  await withClippedDoor(async ({ gw, call, door, id, shown, cli, headFile }) => {
    gw.identity.taint = { ...gw.identity.taint, generation: 2 };
    assert.match(await call("release"), /^awaiting_approval:/);
    const fresh = await projectStagingAction(door, "show", id);
    assert.notEqual(fresh.approval_id, shown.approval_id);
    assert.equal(fresh.changes_digest, shown.changes_digest);
    await assert.rejects(projectStagingAction(door, "show", id, shown.digest, { file: "c.txt" }),
      (e) => e.status === 409 && e.code === "wrong_digest");
    await assert.rejects(cli("approve", shown.digest), (e) => e.code === 1 && e.stderr.includes("wrong_digest"));
    assert.equal(headFile("c.txt"), null);
    assert.notEqual(gw.pullTainted(), null);
    const page = await projectStagingAction(door, "show", id, fresh.digest, { file: "c.txt" });
    assert.equal(page.approval_id, fresh.approval_id);
    assert.ok(page.file.body.includes("+c.txt line 11999\n"));
  });
});

for (const approved of [false, true]) {
  test(`I6: ${approved ? "approved" : "direct"} door release stays committed when the following staging write fails`, async (t) => {
    await world(async ({ gw, call, headFile, events, env }) => {
      await gw.classifyRequest(newTurn("update the notes"));
      if (approved) gw.identity.taint = { ...TAINT };
      assert.match(await call("run", { command: "write a.txt published", authority: "Development" }), /committed 1 file/);
      const { root: work, stagings: [{ id }] } = gw.projectDoor.staging.status();
      const door = gw.door.path;
      if (approved) assert.match(await call("release"), /^awaiting_approval:/);
      const review = approved ? await projectStagingAction(door, "show", id) : null;
      const root = `${env.AXIS_STATE_ROOT}.staging`;
      const turn = join(root, work, "turns", `${id}.json`);
      const head = join(root, work, "head", "state.json");
      const rename = fs.renameSync;
      let published = false;
      let failed = false;
      const fault = t.mock.method(fs, "renameSync", (from, to) => {
        if (published && to === turn) {
          failed = true;
          throw Object.assign(new Error("injected staging write failure"), { code: "EIO" });
        }
        rename(from, to);
        if (to === head) published = true;
      });
      syncBuiltinESMExports();
      try {
        const r = await projectStagingAction(door, approved ? "approve" : "release", id, review?.digest)
          .catch((e) => ({ outcome: e.code }));
        assert.ok(failed, "failed the staging save strictly after the head rename");
        const reader = createStagingStore({ root, work });
        assert.equal(headFile("a.txt"), "published\n");
        assert.equal(reader.generationFiles(0)["a.txt"], undefined);
        assert.deepEqual(reader.generationFiles(1), reader.head().files);
        assert.deepEqual([r.outcome, r.generation], ["released", 1]);
        assert.deepEqual(events("axis.staging.release_refused"), []);
        const records = events("axis.staging.release");
        assert.deepEqual(records.map((e) => [e.outcome, e.generation, e.reconciliation_pending]), [["released", 1, true]]);
        assert.equal(records[0].approval_id, review?.approval_id);
        if (approved) {
          assert.equal(records[0].cleared_mark, true);
          assert.equal(records[0].cleared_taint, true);
          assert.equal(gw.pullTainted(), null);
          await assert.rejects(projectStagingAction(door, "approve", id, review.digest), (e) => e.code === "not_held");
        }
        assert.equal(JSON.parse(readFileSync(turn, "utf8")).base_generation, 0);
        assert.equal(reader.get(id).released_generation, 1);
        const [s] = gw.projectDoor.staging.status().stagings;
        assert.deepEqual([s.base_generation, s.tainted, s.files], [1, false, []]);
      } finally {
        fault.mock.restore();
        syncBuiltinESMExports();
      }
      assert.equal((await projectStagingAction(door, "release", id)).outcome, "nothing_to_release");
      const repaired = JSON.parse(readFileSync(turn, "utf8"));
      assert.deepEqual([repaired.base_generation, repaired.released_generation, repaired.tainted], [1, 1, null]);
      assert.deepEqual(events("axis.staging.release").map((e) => e.outcome), ["released", "nothing_to_release"]);
      assert.equal(events("axis.staging.fence").length, 1);
      assert.equal(events("axis.taint").filter((e) => e.taint.cleared).length, approved ? 1 : 0);
      assert.equal(gw.projectDoor.staging.status().generation, 1);
    }, { sandbox: false, door: true });
  });
}

test("I6: a lock cleanup error is reported alongside the committed release, not as a refusal", async (t) => {
  await world(async ({ gw, call, events, env, headFile }) => {
    await gw.classifyRequest(newTurn("update the notes"));
    await call("run", { command: "write a.txt published", authority: "Development" });
    const { root, stagings: [{ id }] } = gw.projectDoor.staging.status();
    const lock = join(`${env.AXIS_STATE_ROOT}.staging`, root, "lock");
    const rmdir = fs.rmdirSync;
    const fault = t.mock.method(fs, "rmdirSync", (path, ...args) => {
      if (path === lock && headFile("a.txt") === "published\n") throw new Error("injected lock cleanup failure");
      return rmdir(path, ...args);
    });
    syncBuiltinESMExports();
    try {
      const r = await projectStagingAction(gw.door.path, "release", id).catch((e) => ({ outcome: e.code }));
      assert.equal(headFile("a.txt"), "published\n");
      assert.ok(existsSync(lock), "a cleanup failure must not bypass the lock");
      assert.deepEqual([r.outcome, r.generation, r.lock_cleanup_failed], ["released", 1, true]);
      assert.deepEqual(events("axis.staging.release").map((e) => e.lock_cleanup_failed), [true]);
    } finally {
      fault.mock.restore();
      syncBuiltinESMExports();
      if (existsSync(lock)) rmdir(lock);
    }
    assert.equal((await projectStagingAction(gw.door.path, "release", id)).outcome, "nothing_to_release");
  }, { sandbox: false, door: true });
});

test("flag off: no release tool, no staging events, and the head pointer moves as before", async () => {
  await world(async ({ gw, client, call, events }) => {
    await gw.classifyRequest(newTurn("fix the bug and run the tests"));
    const tools = (await client.listTools()).tools.map((t) => t.name);
    assert.equal(tools.includes("release"), false);
    assert.equal(tools.includes("adopt"), false);
    assert.equal(tools.includes("restore"), false);
    const out = await call("run", { command: "write a.txt one", authority: "Development" });
    assert.doesNotMatch(out, /\[staging\]/);
    for (const kind of ["head", "bring_up", "commit"]) assert.equal(events(`axis.staging.${kind}`).length, 0);
  }, { staging: false, sandbox: false });
});
