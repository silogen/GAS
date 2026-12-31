// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The rows a work may reach (shared/session_ceiling.js), at the gateway: a
// start refused for its rows stays refused whatever the session calls next,
// the door says when a session's work has other rows, and a turn outside them
// says why it is ReadOnly.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { askSessionDoor } from "./session_door.js";
import { planMessage } from "./planning.js";
import { startApprover } from "../approver/server.js";
import { requestOnce } from "../approver/protocol.js";
import { defaultCatalogPath } from "../shared/catalog.js";

const okExec = async () => ({ code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
const ipc = (dir, name) =>
  process.platform === "win32" ? `\\\\.\\pipe\\gas-ceil-${randomUUID().slice(0, 8)}-${name}` : join(dir, `${name}.sock`);
const FIX = { messages: [{ role: "user", content: "apply the fix and patch the production file" }] };

/** Gateways over one ledger, under the shipped catalog with `session` in it. */
async function desk(session, fn) {
  const dir = mkdtempSync(join(tmpdir(), "gw-ceiling-"));
  const catalog = join(dir, "catalog.json");
  const shipped = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  const write = (block) => writeFileSync(catalog, JSON.stringify({ ...shipped, session: { ...shipped.session, ...block } }));
  write(session);
  const db = join(dir, "audit.db");
  const open = [];
  const gateway = (env = {}, opts = {}) => {
    const gw = createUnifiedGateway({
      env: {
        AUDIT_DB: db,
        GAS_POLICY_ENGINES: "none",
        GAS_LAYOUT: "user",
        GAS_SELECTOR: "keyword",
        GAS_TURN_STAGING: "off",
        DEVICE_SAMPLE_INTERVAL_MS: "0",
        AXIS_CATALOG: catalog,
        AXIS_WORKSPACE: dir,
        AXIS_STATE_ROOT: join(dir, "state"),
        AXIS_USER: "alice",
        AXIS_SESSION: `s-${randomUUID().slice(0, 8)}`,
        ...env,
      },
      exec: okExec,
      ...opts,
    });
    open.push(gw);
    return gw;
  };
  const leases = () => {
    const h = new Database(db, { readonly: true });
    try {
      return h.prepare("SELECT lease_id, parent_lease_id FROM leases").all();
    } finally {
      h.close();
    }
  };
  try {
    await fn({ dir, gateway, leases, write });
  } finally {
    for (const gw of open.reverse()) await gw.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const INVESTIGATE = { ceiling: ["Investigation", "Remediation", "Testing"], default: ["Investigation", "Testing"], developer: "narrow" };

test("a start refused for GAS_WORK_CEILING stays refused: no call of the session starts work without its rows", async () => {
  await desk(INVESTIGATE, async ({ gateway, leases }) => {
    const gw = gateway({ GAS_WORK_CEILING: "Investigaton", GAS_DELEGATE: "on" });
    for (const command of ["echo one", "echo two"]) {
      const out = await gw.runTool(command);
      assert.equal(out.ran, false, command);
      assert.equal(out.event.block_reason, "unknown_lease");
      assert.match(out.mcpText, /no work \(ceiling_outside\)/);
    }
    await gw.classifyRequest(FIX);
    assert.equal((await gw.runTool("echo three")).ran, false);
    assert.equal((await gw.delegate("Look at the logs")).ok, false, "nor does a delegated task");
    assert.equal(gw.identity.lineageBound, false);
    assert.deepEqual(leases(), [], "nothing was minted");
  });
});

test("GAS_WORK_CEILING is for new work: a resume of work that started with other rows binds it and keeps its rows", async () => {
  await desk(INVESTIGATE, async ({ gateway }) => {
    const first = gateway({ GAS_WORK_CEILING: "Investigation" });
    assert.equal((await first.runTool("echo hi")).ran, true);
    const root = first.identity.lineage.campaign_id;
    const again = gateway({ AXIS_LEASE_ID: root, GAS_WORK_CEILING: "Investigation,Testing" });
    await again.ensureSession();
    assert.equal(again.identity.lineageBound, true, "bound by the start itself, not by a later call");
    assert.equal((await again.runTool("echo hi")).ran, true);
    assert.equal(again.identity.lineage.campaign_id, root);
  });
});

test("the door: a start refused for its rows leaves the session without work until a start with other rows; a work's rows are never silently other than asked", async () => {
  await desk(INVESTIGATE, async ({ dir, gateway, leases }) => {
    const path = ipc(dir, "door");
    const account = { uid: 1001, gid: 1001, pid: 900 };
    const gw = gateway(
      { GATEWAY_SESSION_DOOR: path, GATEWAY_MCP_TOKEN: "tok" },
      { sessionDoor: { readPeer: () => account, lookupAccount: () => ({ name: "alice", uid: 1001, gid: 1001 }) } },
    );
    await gw.door.listen();
    const start = (ask) => askSessionDoor(path, { start: true, ...ask });
    const cli = (...args) =>
      new Promise((resolve) => {
        execFile(
          process.execPath,
          [fileURLToPath(new URL("../scripts/session_door.mjs", import.meta.url)), "start", ...args, "--door", path, "--token-file", join(dir, "token")],
          { timeout: 10_000 },
          (error, _stdout, stderr) => resolve({ code: error ? error.code : 0, stderr }),
        );
      });

    const refused = await start({ newWork: true, ceiling: ["Remediation"] });
    assert.equal(refused.body.unbound.code, "ceiling_outside");
    assert.equal((await gw.runTool("echo hi")).ran, false, "a call does not start work with the default rows instead");
    assert.deepEqual(leases(), []);
    const said = await cli("--new-work", "--ceiling", "Remediation");
    assert.equal(said.code, 1);
    assert.match(said.stderr, /ceiling_outside.*does not allow a work/s);

    const ok = await start({ newWork: true, ceiling: ["Investigation"] });
    assert.equal(ok.status, 200);
    const root = ok.body.lease_id;
    assert.ok(root);
    assert.equal((await gw.runTool("echo hi")).ran, true);

    const now = gw.identity.lineage.lease_id;
    const other = { status: 409, body: { error: "session_has_rows", lease_id: now, ceiling: ["Investigation"] } };
    assert.deepEqual(await start({ ceiling: ["Investigation", "Testing"] }), other);
    assert.deepEqual(await start({ resume: root, ceiling: [] }), other, "on a resume of the same work too");
    assert.equal((await start({ ceiling: ["Investigation"] })).status, 200, "the same rows are no change");
    assert.equal((await start({})).status, 200);
    const cliOther = await cli("--ceiling", "Testing");
    assert.equal(cliOther.code, 1);
    assert.match(cliOther.stderr, /session_has_rows; .*started with the rows Investigation, and a work keeps the rows/);
  });
});

test("a turn outside the work's rows says so on a call it blocks, and an approved plan says the turn is still ReadOnly", async () => {
  await desk(INVESTIGATE, async ({ dir, gateway }) => {
    const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin") };
    const approver = await startApprover({ gatewaySocket: sockets.gateway, adminSocket: sockets.admin, timeoutS: 30 });
    const gw = gateway({ APPROVER_GATEWAY_SOCKET: sockets.gateway });
    try {
      await gw.classifyRequest(FIX);
      const out = await gw.runTool("git push origin HEAD:main");
      assert.equal(out.event.envelope, "ReadOnly");
      assert.equal(out.ran, false);
      assert.match(out.mcpText, /asked for Remediation, which this work may not use \(its rows: Investigation, Testing\)/);

      const planned = gw.submitPlan({ plan: "1. Patch src/app.py", needs: "WriteCapable" });
      let pending = [];
      for (let i = 0; i < 200 && !pending.length; i++) {
        pending = (await requestOnce(sockets.admin, { approver: "bob", op: "list" })).pending ?? [];
        if (!pending.length) await new Promise((r) => setTimeout(r, 10));
      }
      const { approval } = await requestOnce(sockets.admin, { approver: "bob", op: "show", approval_id: pending[0].approval_id });
      const answer = { approver: "bob", op: "approve", approval_id: pending[0].approval_id, plan_digest: approval.plan_digest };
      assert.equal((await requestOnce(sockets.admin, answer)).type, "ok");
      const r = await planned;
      assert.equal(r.outcome, "approved");
      assert.equal(r.envelope, "ReadOnly");
      assert.match(planMessage(r), /cannot be carried out: .*asked for Remediation/);

      await gw.classifyRequest({ messages: [...FIX.messages, { role: "assistant", content: "ok" }, { role: "user", content: "investigate why the job failed" }] });
      await gw.runTool("echo hi");
      assert.equal(gw.identity.outsideCeiling, null, "the next turn, inside the rows, says nothing of it");
    } finally {
      await approver.close();
    }
  });
});

test("a turn that would keep its lease does not once the session block leaves its row out: it is ReadOnly from the next call on", async () => {
  await desk(INVESTIGATE, async ({ gateway, write }) => {
    const gw = gateway();
    const said = [];
    const ask = async () => {
      said.push({ role: "user", content: "run the tests" });
      await gw.classifyRequest({ messages: [...said] });
      said.push({ role: "assistant", content: "ok" });
      return (await gw.runTool("echo hi")).event;
    };
    const first = await ask();
    assert.equal(first.envelope, "ExecuteLocal");
    const kept = await ask();
    assert.deepEqual([kept.envelope, kept.lease_id], ["ExecuteLocal", first.lease_id], "the next such turn keeps the lease");
    write({ ceiling: ["Investigation"], default: ["Investigation"], developer: "narrow" });
    const inTurn = (await gw.runTool("echo hi")).event;
    assert.notEqual(inTurn.envelope, "ExecuteLocal", "a call of the same turn");
    for (let i = 0; i < 2; i++) {
      const after = await ask();
      assert.equal(after.envelope, "ReadOnly");
      assert.notEqual(after.lease_id, first.lease_id);
    }
    assert.equal(gw.identity.outsideCeiling.label, "Testing");
  });
});
