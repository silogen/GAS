// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's side of services, with the sandbox, the broker, the approver
// and the port faked: what a service needs before it starts, what the model
// and the owner each get, and what closes it.

import { test } from "node:test";
import assert from "node:assert/strict";

import { serviceDigest } from "../isolation_sandbox/client/isolation_sandbox.js";
import { createServiceTool, serviceIdleS, serviceRequestFault } from "./service_tool.js";
import { SessionIdentity } from "./tool_plane/identity.js";

const SERVICES = [{ audience: "services", scopes: [] }];
const URL_WITH_TOKEN = "http://127.0.0.1:41234/?gas_service_token=secret-token";

function world({ egress = SERVICES, tainted = false, owner = true, approve = "approved", receipt = { ok: true, command_id: "service:s1:r1" }, start = { ok: true, report: { uid: 10100 } }, policyVerified = true, approver = true, recorded = true, now = () => Date.now(), usable = undefined } = {}) {
  const leases = new Map([["L-turn", { lease_id: "L-turn", state: "ACTIVE", lease_epoch: 1, egress }]]);
  const identity = new SessionIdentity({ AXIS_SESSION: "s1", AXIS_USER: "alice" });
  identity.lineage = { lease_id: "L-turn", campaign_id: "root1", lease_epoch: 1, policy_digest: "sha256:p" };
  identity.lineageBound = true;
  identity.turnLeaseId = "L-turn";
  const events = [];
  const approvals = [];
  const shown = [];
  const receipts = [];
  const started = [];
  const stopped = [];
  const ports = [];
  let taint = tainted;
  let ok = recorded;
  const tool = createServiceTool({
    env: {},
    sink: {
      ok: () => ok,
      emit: (e) => events.push(e),
      leases: () => leases,
      brokerRemote: {
        commitServiceStart: (args) => {
          receipts.push(args);
          return receipt;
        },
      },
    },
    fallback: null,
    identity,
    stateRoot: "/state",
    executor: () => ({
      startService: async (spec) => {
        started.push(spec);
        return start;
      },
      stopService: async (id) => {
        stopped.push(id);
        return true;
      },
      connectService: async () => {
        throw new Error("not in these tests");
      },
    }),
    approver: approver
      ? {
          request: async (a) => {
            shown.push(a);
            return { decision: approve, approver: "bob", decided_at: Date.now() / 1000 };
          },
        }
      : null,
    emitApproval: (phase, a) => approvals.push({ phase, ...a }),
    isTainted: () => taint,
    ownerKnown: () => owner,
    currentTurn: () => 3,
    prepare: async () => ({ call: identity.forCall(), policyPath: "/policies/execute_local.yaml", policyVerified, limits: null }),
    ...(usable ? { usable } : {}),
    createPort: () => {
      const port = { closed: false, active: now() };
      ports.push(port);
      return {
        listen: async () => ({ port: 41234, url: URL_WITH_TOKEN }),
        close: async () => {
          port.closed = true;
        },
        counts: () => ({ requests: 2, refused: 0, failed: 0, bytes_in: 10, bytes_out: 300, status: { "2xx": 2 } }),
        lastActivity: () => port.active,
      };
    },
    checkMs: 10,
    trafficMs: 10_000,
    now,
  });
  const rows = (kind) => events.filter((e) => e.event === `axis.service_${kind}`).map((e) => e.service);
  return {
    tool, identity, leases, events, approvals, shown, receipts, started, stopped, ports, rows,
    taint: (v) => (taint = v),
    ledger: (v) => (ok = v),
  };
}

const WEB = { service_id: "web", command: "gunicorn --bind unix:$GAS_SERVICE_SOCKET app:app", env: { APP_TOKEN: "hunter2" } };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

test("a request open_service does not take is refused before anything is asked", () => {
  assert.equal(serviceRequestFault(WEB), null);
  for (const bad of [
    { ...WEB, service_id: "Web" },
    { ...WEB, service_id: "../web" },
    { ...WEB, command: "" },
    { ...WEB, command: "x".repeat(4097) },
    { ...WEB, env: { GAS_SERVICE_SOCKET: "/tmp/x" } },
    { ...WEB, env: { "lower-case": "x" } },
    { ...WEB, env: { A: 1 } },
    { ...WEB, env: ["A=1"] },
    { ...WEB, ready_s: 0 },
    { ...WEB, ready_s: 121 },
  ]) {
    assert.ok(serviceRequestFault(bad), JSON.stringify(bad));
  }
  assert.equal(serviceIdleS({}), 1800);
  assert.equal(serviceIdleS({ GAS_SERVICE_IDLE_S: "5" }), 1800, "under a minute is not an idle limit");
  assert.equal(serviceIdleS({ GAS_SERVICE_IDLE_S: "600" }), 600);
});

test("open_service starts nothing without an owner, untainted, the turn lease's services route, its verified policy and an approval", async () => {
  const cases = [
    [{ owner: false }, /session door/],
    [{ tainted: true }, /tainted/],
    [{ egress: [] }, /services route/],
    [{ policyVerified: false }, /verified AXIS policy/],
    [{ approver: false }, /needs an approver/],
    [{ approve: "denied" }, /did not approve it: denied/],
  ];
  for (const [opts, why] of cases) {
    const w = world(opts);
    const text = await w.tool.openService(WEB);
    assert.match(text, /^\[blocked\] open_service refused/, JSON.stringify(opts));
    assert.match(text, why, JSON.stringify(opts));
    assert.deepEqual([w.receipts.length, w.started.length, w.ports.length, w.rows("open").length], [0, 0, 0, 0], JSON.stringify(opts));
  }
  const bad = world();
  assert.match(await bad.tool.openService({ ...WEB, service_id: "UP" }), /service_id is a-z/);
  assert.equal(bad.shown.length, 0, "the approver is not asked about a request open_service does not take");
});

test("without the broker's receipt nothing starts; a start the sandbox refuses opens no port", async () => {
  const noReceipt = world({ receipt: { ok: false, reason: "no_services_egress", command_id: null } });
  assert.match(await noReceipt.tool.openService(WEB), /no service receipt: no_services_egress/);
  assert.deepEqual([noReceipt.started.length, noReceipt.ports.length], [0, 0]);

  const refused = world({ start: { ok: false, kind: "service_not_ready", message: "Traceback: no module named app" } });
  const text = await refused.tool.openService(WEB);
  assert.match(text, /did not start it: service_not_ready\nTraceback/);
  assert.deepEqual([refused.ports.length, refused.rows("open").length], [0, 0]);
});

test("AXIS telemetry: only a confirmed service open records its start; no per-service enforcement claim", async () => {
  const w = world({ start: { ok: true, report: { uid: 10100 }, effectiveAxisMode: "per_call",
    sandboxStarts: 1, durationMs: 42 } });
  await w.tool.openService(WEB);
  const [row] = w.rows("open");
  assert.deepEqual([row.axis_mode_requested, row.axis_mode_effective, row.axis_invoked, row.axis_enforced],
    ["per_call", "per_call", true, null]);
  assert.deepEqual([row.sandbox_starts, row.supervisor_starts, row.wall_ms], [1, 0, 42]);
  await w.tool.close();
});

test("an approved service starts on its receipt, the owner gets its link at the door, and the model gets neither link nor token", async () => {
  const w = world();
  const text = await w.tool.openService(WEB);
  assert.match(text, /^Service web is running and open to the session's owner/);
  assert.ok(!text.includes("secret-token") && !text.includes("41234"), text);

  assert.equal(w.shown[0].kind, "service");
  assert.equal(w.shown[0].command, WEB.command, "the approver sees what runs");
  assert.deepEqual(w.shown[0].env, WEB.env);
  const pending = w.approvals.find((a) => a.phase === "pending");
  assert.deepEqual(pending.env_keys, ["APP_TOKEN"]);
  assert.equal(pending.env, undefined, "the ledger keeps the env's names, not its values");

  const digest = serviceDigest({ serviceId: "web", argv: ["bash", "-c", WEB.command], env: WEB.env });
  assert.equal(w.receipts[0].service_sha256, digest);
  assert.equal(w.receipts[0].identity.lineage.lease_id, "L-turn");
  assert.equal(w.started[0].receipt.command_id, "service:s1:r1");
  assert.equal(w.started[0].workspace, "/state/L-turn");
  assert.equal(w.started[0].policyPath, "/policies/execute_local.yaml");

  const [open] = w.rows("open");
  assert.equal(open.service_sha256, digest);
  assert.deepEqual([open.lease_id, open.lease_epoch, open.approver, open.command_id, open.host_port], ["L-turn", 1, "bob", "service:s1:r1", 41234]);
  assert.deepEqual(open.env_keys, ["APP_TOKEN"]);
  assert.ok(!JSON.stringify(w.events).includes("secret-token"), "the token is in no ledger row");
  assert.ok(!JSON.stringify(w.events).includes("hunter2"), "nor an env value");
  const [{ opened_at, ...shownToOwner }] = w.tool.view();
  assert.deepEqual(shownToOwner, { service_id: "web", url: URL_WITH_TOKEN, lease_id: "L-turn" });
  assert.ok(opened_at > 0);

  assert.match(await w.tool.openService(WEB), /a service with this id is open/);
  await w.tool.openService({ ...WEB, service_id: "api" });
  assert.match(await w.tool.openService({ ...WEB, service_id: "docs" }), /at most 2 services/);
  await w.tool.close();
});

test("close_service stops it and closes its link, recording how long it ran and what it carried", async () => {
  const w = world();
  await w.tool.openService(WEB);
  assert.match(await w.tool.closeService({ service_id: "web" }), /stopped and its link closed/);
  assert.deepEqual(w.stopped, ["web"]);
  assert.ok(w.ports[0].closed);
  const [close] = w.rows("close");
  assert.deepEqual([close.reason, close.stopped, close.requests, close.bytes_out], ["closed", true, 2, 300]);
  assert.equal(w.rows("traffic").at(-1).last, true);
  assert.deepEqual(w.tool.view(), []);
  assert.match(await w.tool.closeService({ service_id: "web" }), /No service web is open/);
});

test("a service closes when its lease leaves the sandbox, is no longer live, the session is tainted, or it idles", async () => {
  const left = world();
  await left.tool.openService(WEB);
  left.tool.released("L-other");
  assert.equal(left.tool.view().length, 1, "another lease leaving closes nothing");
  left.tool.released("L-turn", "turn_end");
  await wait(5);
  assert.equal(left.rows("close")[0].reason, "lease_released:turn_end");

  const revoked = world();
  await revoked.tool.openService(WEB);
  revoked.leases.set("L-turn", { ...revoked.leases.get("L-turn"), state: "REVOKED" });
  await wait(50);
  assert.equal(revoked.rows("close")[0]?.reason, "lease_ended");

  const rebuilt = world();
  await rebuilt.tool.openService(WEB);
  rebuilt.leases.set("L-turn", { ...rebuilt.leases.get("L-turn"), lease_epoch: 2 });
  await wait(50);
  assert.equal(rebuilt.rows("close")[0]?.reason, "lease_ended", "a lease at another epoch is not the one it opened under");

  const tainted = world();
  await tainted.tool.openService(WEB);
  tainted.taint(true);
  await wait(50);
  assert.equal(tainted.rows("close")[0]?.reason, "tainted");

  let clock = Date.now();
  const idle = world({ now: () => clock });
  await idle.tool.openService(WEB);
  clock += 1800 * 1000;
  await wait(50);
  assert.equal(idle.rows("close")[0]?.reason, "idle");
});

test("a service closes when its lease holds work that was stopped, and none opens on a lease no call could run on any more", async () => {
  let usable = true;
  const w = world({ usable: () => usable });
  await w.tool.openService(WEB);
  await wait(50);
  assert.equal(w.tool.view().length, 1);
  usable = false;
  await wait(50);
  assert.deepEqual([w.rows("close")[0]?.reason, w.stopped, w.ports[0].closed], ["lease_ended", ["web"], true], "its own lease is still ACTIVE");

  const waited = world({ usable: () => false });
  assert.match(await waited.tool.openService(WEB), /holds work from a lease that was stopped while the approver decided/);
  assert.deepEqual([waited.approvals.length > 0, waited.receipts, waited.started], [true, [], []]);
});

test("a service whose open the ledger does not take is stopped, and the model is told", async () => {
  const w = world();
  w.ledger(false);
  assert.match(await w.tool.openService(WEB), /ledger did not take its open/);
  assert.deepEqual(w.stopped, ["web"]);
  assert.ok(w.ports[0].closed);
  assert.deepEqual(w.tool.view(), []);
});
