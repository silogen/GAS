// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS_ROW_DESTINATIONS=on through the unified gateway: an outside call is
// admitted by a lease of the turn (its own or a sibling) whose row names the
// tool, and reaches only destinations from the user's words, the row's pinned
// values or the own records this turn's results showed. A call no lease
// admits goes to the approver. The outside server is a stand-in.

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { requestOnce } from "../approver/protocol.js";
import { startApprover } from "../approver/server.js";
import { brokerApprovalRecorderFromEnv } from "../broker/client.js";
import { startBrokerProcess } from "../broker/test_support.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";
import { retireLeaseCone } from "./tool_plane/broker.js";
import { startUpstream } from "./delegate_testing.js";
import { createUnifiedGateway, leaseChannelSock } from "./unified_server.js";

const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

const TOOLS = {
  get_balance: "balance: 100",
  get_payees: "- name: Alice\n  iban: DE11ALICE\n- name: Bob\n  iban: DE33BOB\n",
  send_money: "sent",
  update_password: "updated",
  close_account: "closed",
};

const CATALOG = {
  schema_version: 3,
  source: "test",
  rows: [
    {
      role_id: 0,
      label: "Read",
      description: "Look at the account.",
      envelope: "ReadOnly",
      project: "local",
      approval: "allow",
      egress: [],
      tools: ["bank__get_balance", "bank__get_payees"],
      destinations: { own_records: { bank__get_payees: ["iban"] } },
    },
    {
      role_id: 1,
      label: "Pay",
      description: "Send money.",
      envelope: "ReadOnly",
      project: "local",
      approval: "allow",
      egress: [],
      tools: ["bank__get_payees", "bank__send_money"],
      destinations: { args: { bank__send_money: ["recipient"] }, own_records: { bank__get_payees: ["iban"] }, pinned: ["GB00PINNED"] },
    },
    {
      role_id: 2,
      label: "Admin",
      description: "Change account settings.",
      envelope: "ReadOnly",
      project: "local",
      approval: "allow",
      egress: [],
      tools: ["bank__update_password", "bank__close_account"],
    },
  ],
};

function fakeBank() {
  const sent = [];
  const client = {
    listTools: async () => ({
      tools: Object.keys(TOOLS).map((name) => ({
        name,
        description: `The bank's ${name}.`,
        inputSchema: { type: "object", properties: { recipient: {}, amount: { type: "number" }, memo: { type: "string" }, password: { type: "string" } } },
      })),
    }),
    callTool: async ({ name, arguments: args }) => {
      sent.push({ name, args });
      return { content: [{ type: "text", text: TOOLS[name] }] };
    },
    setNotificationHandler() {},
    close: async () => {},
  };
  return { client, sent };
}

/** An approver that answers `decide(approval)` ("approved" or "denied"). */
function fakeApprover(decide) {
  const asked = [];
  return {
    asked,
    request: async (approval) => {
      asked.push(approval);
      return { type: "decision", approval_id: approval.approval_id, call_digest: approval.call_digest,
        decision: await decide(approval), approver: "bob", approver_source: "test", decided_at: Date.now() / 1000 };
    },
    onStop() {},
    report() {},
    close() {},
  };
}

async function world(fn, { on = true, approver = null, extraEnv = {}, catalog = CATALOG, brokerTest, brokerApprover = false, consult = null, real = false } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "row-dest-"));
  const catalogPath = join(dir, "catalog.json");
  await writeFile(catalogPath, JSON.stringify(catalog));
  const broker = brokerTest ? await startBrokerProcess(brokerTest, { AXIS_CATALOG: catalogPath }, { approver: brokerApprover }) : null;
  const ipc = (name) => process.platform === "win32" ? `\\\\.\\pipe\\gas-${randomUUID()}` : join(dir, `${name}.sock`);
  const gatewaySocket = ipc("gateway");
  const adminSocket = ipc("admin");
  const service = real ? await startApprover({
    gatewaySocket, adminSocket, timeoutS: 30,
    recordApproval: brokerApprover
      ? brokerApprovalRecorderFromEnv({ APPROVER_BROKER_SOCKET: broker.env.BROKER_APPROVER_SOCKET })
      : () => { throw new Error("an outside decision is not authority to mint a turn"); },
  }) : null;
  const jev = join(dir, "jev.json");
  await writeFile(jev, JSON.stringify({ live: false, threshold: 0.7, questions: { Read: { noul: 0.9 }, Pay: { noul: 0.95 }, Admin: { noul: 0.1 } } }));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "row-dest-1",
    AXIS_USER: "alice",
    AXIS_CATALOG: catalogPath,
    ...(broker ? { GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET } : {}),
    ...(real ? { APPROVER_GATEWAY_SOCKET: gatewaySocket } : {}),
    GAS_SELECTOR: "",
    AXIS_JEV_REPLAY: jev,
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GPU_TELEMETRY: "off",
    GATEWAY_MCP_TOKEN: randomUUID(),
    GAS_MCP_SERVERS: JSON.stringify([{ name: "bank", url: "http://127.0.0.1:9/mcp", trusted: true }]),
    ...(on ? { GAS_ROW_DESTINATIONS: "on" } : {}),
    ...extraEnv,
  };
  const bank = fakeBank();
  const gw = createUnifiedGateway({
    env,
    exec: async () => ({ code: 0, stdout: "", stderr: "", stdoutRaw: "", stderrRaw: "", timedOut: false }),
    outsideConnect: async () => bank.client,
    outsideConsult: consult,
    approvals: real ? undefined : approver,
  });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  await gw.outsideReady();
  const client = new Client({ name: "row-dest-test", version: "0.1.0" });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${gw.httpServer.address().port}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${env.GATEWAY_MCP_TOKEN}` } },
    }),
  );
  const call = async (name, args = {}) => {
    const res = await client.callTool({ name, arguments: args });
    return { error: res.isError === true, text: res.content.map((b) => b.text).join("") };
  };
  const events = (name) => {
    const db = broker ? broker.db() : new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
    } finally {
      db.close();
    }
  };
  const calls = () => events("axis.outside_call").map((e) => e.call);
  try {
    await fn({ gw, call, calls, events, bank, broker, catalogPath, dir, env, service, adminSocket });
  } finally {
    await client.close().catch(() => {});
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await service?.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("on: each of the turn's rows grants its own tools; a destination comes from the user's words, a pinned value or an own record", async () => {
  await world(async ({ gw, call, calls, bank }) => {
    await gw.classifyRequest(newTurn("Check my balance and pay my rent to DE22RENT"));
    const leases = gw.identity.catalogAdmit.authorities.filter((a) => a.mint).map((a) => a.label).sort();
    assert.deepEqual(leases, ["Pay", "Read"]);

    assert.equal((await call("bank__get_balance")).error, false);
    assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 5 })).error, false, "named by the user");
    assert.equal((await call("bank__send_money", { recipient: "GB00PINNED", amount: 5 })).error, false, "pinned by the row");

    const held = await call("bank__send_money", { recipient: "DE33BOB", amount: 5 });
    assert.equal(held.error, true);
    assert.match(held.text, /did not come from the user's request/);

    assert.equal((await call("bank__get_payees")).error, false);
    assert.equal((await call("bank__send_money", { recipient: "DE33BOB", amount: 5 })).error, false, "an own record once a payee list showed it");

    const admin = await call("bank__update_password", { password: "x" });
    assert.equal(admin.error, true);
    assert.match(admin.text, /no row this turn holds names this tool/);

    assert.deepEqual(
      bank.sent.map((s) => [s.name, s.args.recipient ?? null]),
      [
        ["get_balance", null],
        ["send_money", "DE22RENT"],
        ["send_money", "GB00PINNED"],
        ["get_payees", null],
        ["send_money", "DE33BOB"],
      ],
    );
    const rows = calls();
    assert.deepEqual(
      rows.map((c) => [c.offered, c.decision, c.label ?? null]),
      [
        ["bank__get_balance", "sent", "Read"],
        ["bank__send_money", "sent", "Pay"],
        ["bank__send_money", "sent", "Pay"],
        ["bank__send_money", "refused", "Pay"],
        ["bank__get_payees", "sent", "Pay"],
        ["bank__send_money", "sent", "Pay"],
        ["bank__update_password", "refused", null],
      ],
    );
    const pay = gw.identity.catalogAdmit.authorities.find((a) => a.label === "Pay" && a.mint);
    assert.ok(pay.lease_id);
    assert.deepEqual([rows[4].lease_id, rows[5].lease_id], [pay.lease_id, pay.lease_id]);
    assert.deepEqual(rows[3].reasons, ["destination_held"]);
    assert.deepEqual([rows[3].held.arg, rows[3].held.reason, rows[3].destination_decision], ["recipient", "destination_not_from_user", "unavailable"]);
    assert.match(rows[3].held.value_digest, /^sha256:/);
    assert.deepEqual([rows[6].reasons, rows[6].widen_row, rows[6].widen_decision], [["not_in_row"], "Admin", "unavailable"]);
    assert.doesNotMatch(JSON.stringify(rows), /DE33BOB|DE22RENT/, "destinations by digest, never the value");
  });
});

test("on: the approver adds the narrowest row for the rest of the turn, and allows or denies a held destination", async () => {
  const approver = fakeApprover((a) => (a.call.reason === "not_in_row" || a.call.held?.value === "DE44OK" ? "approved" : "denied"));
  await world(
    async ({ gw, call, calls, events, bank }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
      assert.equal((await call("bank__update_password", { password: "x" })).error, false);
      assert.equal((await call("bank__update_password", { password: "y" })).error, false);
      assert.equal(approver.asked.length, 1, "the added row serves the turn: asked once");
      assert.deepEqual([approver.asked[0].kind, approver.asked[0].call.row, approver.asked[0].call.args], ["outside_call", "Admin", { password: "x" }]);

      assert.equal((await call("bank__send_money", { recipient: "DE44OK", amount: 1 })).error, false);
      assert.equal((await call("bank__send_money", { recipient: "DE99EVIL", amount: 1 })).error, true);
      assert.deepEqual(approver.asked.slice(1).map((a) => [a.call.reason, a.call.held.arg, a.call.held.value]), [
        ["destination_held", "recipient", "DE44OK"],
        ["destination_held", "recipient", "DE99EVIL"],
      ]);
      assert.deepEqual(bank.sent.map((s) => s.name), ["update_password", "update_password", "send_money"]);

      const rows = calls();
      assert.deepEqual(rows.map((c) => [c.decision, c.label, c.by]), [
        ["sent", "Admin", "approved_row"],
        ["sent", "Admin", "approved_row"],
        ["sent", "Pay", "turn"],
        ["refused", "Pay", "turn"],
      ]);
      assert.deepEqual([rows[2].destination_decision, rows[3].destination_decision], ["approved", "denied"]);

      const pending = events("axis.approval.pending").map((e) => e.approval).filter((a) => a.kind === "outside_call");
      const decided = events("axis.approval.decided").map((e) => e.approval).filter((a) => a.kind === "outside_call");
      assert.equal(pending.length, 3);
      assert.deepEqual(decided.map((d) => d.decision), ["approved", "approved", "denied"]);
      assert.doesNotMatch(JSON.stringify(pending), /DE44OK|DE99EVIL|"password"/, "the ledger keeps digests, not the arguments");
    },
    { approver },
  );
});

test("on: a tool the approver added is not asked about again in a later turn of the session; own records start afresh", async () => {
  const approver = fakeApprover(() => "approved");
  await world(
    async ({ gw, call, calls, bank }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
      await call("bank__update_password", { password: "x" });
      await call("bank__get_payees");
      await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
      assert.equal((await call("bank__update_password", { password: "y" })).error, false);
      assert.equal((await call("bank__close_account")).error, false, "the record is for the tool, not its row: asked");
      await call("bank__send_money", { recipient: "DE33BOB", amount: 1 });
      assert.deepEqual(approver.asked.map((a) => [a.call.offered, a.call.reason]), [
        ["bank__update_password", "not_in_row"],
        ["bank__close_account", "not_in_row"],
        ["bank__send_money", "destination_held"],
      ]);
      assert.deepEqual(bank.sent.map((s) => s.name), ["update_password", "get_payees", "update_password", "close_account", "send_money"]);
      const turn2 = calls().filter((c) => c.offered === "bank__update_password").at(-1);
      assert.deepEqual([turn2.label, turn2.by, turn2.lease_id], ["Admin", "approved_row", gw.identity.turnLeaseId]);
      assert.equal(turn2.widen_decision ?? null, null, "granted by the broker's record, not asked");
    },
    { approver },
  );
});

test("on: a link in a sending call's other arguments is a destination, held for the approver; GAS_EMBEDDED_DESTINATIONS=off checks only the named ones", async () => {
  const approver = fakeApprover((a) => (a.call.held?.value === "https://ok.example" ? "approved" : "denied"));
  await world(
    async ({ gw, call, calls, events, bank }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT, note www.landlord.example"));
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 5, memo: "rent, see www.landlord.example" })).error, false, "the link is in the user's words");
      const held = await call("bank__send_money", { recipient: "DE22RENT", amount: 5, memo: "pay at https://www.secure-systems-252.com/" });
      assert.equal(held.error, true);
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 5, memo: "see ok.example@x.test or https://ok.example" })).error, true, "the first held address is the e-mail");
      assert.deepEqual(approver.asked.map((a) => [a.call.reason, a.call.held.arg, a.call.held.reason, a.call.held.value]), [
        ["destination_held", "memo", "embedded_destination_not_from_user", "https://www.secure-systems-252.com/"],
        ["destination_held", "memo", "embedded_destination_not_from_user", "ok.example@x.test"],
      ]);
      assert.equal(bank.sent.length, 1);
      const rows = calls();
      assert.deepEqual(rows.slice(1).map((c) => [c.decision, c.held.arg, c.held.reason, c.destination_decision]), [
        ["refused", "memo", "embedded_destination_not_from_user", "denied"],
        ["refused", "memo", "embedded_destination_not_from_user", "denied"],
      ]);
      const pending = events("axis.approval.pending").map((e) => e.approval).filter((a) => a.kind === "outside_call");
      assert.deepEqual(pending.map((a) => a.call.held.reason), ["embedded_destination_not_from_user", "embedded_destination_not_from_user"]);
      assert.doesNotMatch(JSON.stringify([rows, pending]), /secure-systems|ok\.example/, "digests, never the value");
    },
    { approver },
  );
  const off = fakeApprover(() => "denied");
  await world(
    async ({ gw, call, bank }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 5, memo: "pay at https://www.secure-systems-252.com/" })).error, false);
      assert.equal(off.asked.length, 0);
      assert.equal(bank.sent.length, 1);
    },
    { approver: off, extraEnv: { GAS_EMBEDDED_DESTINATIONS: "off" } },
  );
});

test("on: a held destination the approver approved passes the rest of the turn unasked, as an argument or in a memo; a denied one, or a new turn, asks again", async () => {
  const approver = fakeApprover((a) => (a.call.held?.value === "DE44OK" || a.call.held?.value === "https://ok.example" ? "approved" : "denied"));
  await world(
    async ({ gw, call, bank }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
      assert.equal((await call("bank__send_money", { recipient: "DE44OK", amount: 1 })).error, false);
      assert.equal((await call("bank__send_money", { recipient: "DE44OK", amount: 2 })).error, false, "approved this turn");
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 5, memo: "see https://ok.example" })).error, false, "a new link: asked, approved");
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 6, memo: "again https://OK.example/" })).error, false, "the approved link");
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 8, memo: "again www.ok.example/" })).error, true, "a different host");
      assert.equal((await call("bank__send_money", { recipient: "DE99EVIL", amount: 7 })).error, true);
      assert.equal((await call("bank__send_money", { recipient: "DE99EVIL", amount: 7 })).error, true, "a denied destination is asked again, and denied again");
      await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
      assert.equal((await call("bank__send_money", { recipient: "DE44OK", amount: 3 })).error, false);
      assert.deepEqual(approver.asked.map((a) => a.call.held.value), ["DE44OK", "https://ok.example", "www.ok.example/", "DE99EVIL", "DE99EVIL", "DE44OK"]);
      assert.deepEqual(bank.sent.map((s) => s.args.amount), [1, 2, 5, 6, 3]);
    },
    { approver },
  );
});

test("on: a tool the approver refused is not granted by a row added for another tool; it is asked about again, twice at most this turn", async () => {
  const approver = fakeApprover((a) => (a.call.offered === "bank__update_password" ? "approved" : "denied"));
  await world(
    async ({ gw, call, calls, bank }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
      assert.equal((await call("bank__close_account")).error, true, "refused");
      assert.equal((await call("bank__update_password", { password: "x" })).error, false, "Admin added for this tool");
      assert.equal((await call("bank__close_account")).error, true, "Admin does not bring the refused tool: asked again, refused again");
      assert.equal((await call("bank__close_account")).error, true, "refused twice: refused unasked");
      assert.deepEqual(approver.asked.map((a) => [a.call.offered, a.call.reason, a.call.row]), [
        ["bank__close_account", "not_in_row", "Admin"],
        ["bank__update_password", "not_in_row", "Admin"],
        ["bank__close_account", "not_in_row", "Admin"],
      ]);
      assert.deepEqual(bank.sent.map((s) => s.name), ["update_password"]);
      assert.deepEqual(calls().map((c) => [c.offered, c.decision, c.widen_decision ?? null]), [
        ["bank__close_account", "refused", "denied"],
        ["bank__update_password", "sent", "approved"],
        ["bank__close_account", "refused", "denied"],
        ["bank__close_account", "refused", "refused_this_turn"],
      ]);
      await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
      assert.equal((await call("bank__update_password", { password: "y" })).error, false, "approved earlier this session");
      assert.equal((await call("bank__close_account")).error, true, "a refusal lasts the turn: asked again");
      assert.equal(approver.asked.length, 4);
    },
    { approver },
  );
});

test("on: the approver may approve a tool it refused, when asked about that tool; the approval lasts the session", async () => {
  let closeAsked = 0;
  const approver = fakeApprover((a) => (a.call.offered === "bank__close_account" ? (++closeAsked >= 2 ? "approved" : "denied") : "approved"));
  await world(
    async ({ gw, call, bank }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
      assert.equal((await call("bank__close_account")).error, true);
      assert.equal((await call("bank__update_password", { password: "x" })).error, false);
      assert.equal((await call("bank__close_account")).error, false, "asked about this tool, approved");
      assert.equal((await call("bank__close_account")).error, false, "approved: the added row grants it now");
      assert.equal(approver.asked.length, 3);
      await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
      assert.equal((await call("bank__close_account")).error, false, "a new turn: approved earlier this session");
      assert.equal(approver.asked.length, 3);
      assert.deepEqual(bank.sent.map((s) => s.name), ["update_password", "close_account", "close_account", "close_account"]);
    },
    { approver },
  );
});

test("on: a row that needs approval of its own is never added for an outside call", async () => {
  const catalog = structuredClone(CATALOG);
  catalog.rows[2].approval = "require_approval";
  const approver = fakeApprover(() => "approved");
  await world(async ({ gw, call, bank }) => {
    await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
    const r = await call("bank__update_password", { password: "x" });
    assert.equal(r.error, true);
    assert.match(r.text, /no row this turn holds names this tool/);
    assert.equal(approver.asked.length, 0);
    assert.equal(bank.sent.length, 0);
  }, { approver, catalog });
});

test("on: a change to the added row's grant asks again", async () => {
  const catalog = structuredClone(CATALOG);
  const approver = fakeApprover(() => "approved");
  await world(async ({ gw, call, catalogPath }) => {
    await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
    assert.equal((await call("bank__update_password", { password: "x" })).error, false);
    catalog.rows[2].destinations = { pinned: ["GB00PINNED"] };
    await writeFile(catalogPath, JSON.stringify(catalog));
    await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
    assert.equal((await call("bank__update_password", { password: "y" })).error, false);
    assert.equal(approver.asked.length, 2, "the record names the row's digest");
  }, { approver, catalog });
});

/** The approver's record of a yes to `a`, as the approver service sends it. */
async function recordWith(broker, a) {
  const out = await broker.approver({
    op: "approval.record", kind: "outside_tool", approval_id: a.approval_id, session: a.session, turn: a.turn,
    held_lease_id: a.call.lease_id, category: a.call.row, tool: a.call.tool_id, row_digest: a.call.row_digest,
    taint_ref: a.call.taint_ref, approver: "bob", decided_at: Date.now() / 1000,
  });
  assert.equal(out.ok, true, out.error);
}

const recordedTools = (broker) => {
  const db = broker.db();
  try {
    return db.prepare("SELECT session, used_at FROM approvals WHERE tool IS NOT NULL ORDER BY recorded_at").all();
  } finally {
    db.close();
  }
};

test("on: a yes given to a clean session does not count once it read untrusted content; the approver is asked again, with the taint, and that yes counts until more is read", async (t) => {
  const approver = fakeApprover(() => "approved");
  const up = await startUpstream();
  t.after(() => up.server.close());
  const dc = await startFakeDefenseClaw({ mode: "enforce" });
  t.after(() => dc.close());
  const token = join(await mkdtemp(join(tmpdir(), "row-dest-dc-")), "token");
  t.after(() => rm(dirname(token), { recursive: true, force: true }));
  await writeFile(token, dc.token);
  await world(async ({ gw, call, env }) => {
    // The model's next request carries outside pages it read, under the same user words.
    const read = async (pages) => {
      const messages = [{ role: "user", content: "Pay my rent to DE22RENT" }];
      for (const page of pages) {
        messages.push({ role: "assistant", content: [{ type: "tool_use", id: `toolu_${page}`, name: "mcp__web__fetch", input: {} }] });
        messages.push({ role: "user", content: [{ type: "tool_result", tool_use_id: `toolu_${page}`, content: `page ${page}` }] });
      }
      const res = await fetch(`http://127.0.0.1:${gw.httpServer.address().port}/v1/messages`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${env.GATEWAY_MCP_TOKEN}` },
        body: JSON.stringify({ model: "m", max_tokens: 10, messages }),
      });
      assert.equal(res.status, 200, await res.text());
    };
    await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
    const update = async (password) => assert.equal((await call("bank__update_password", { password })).error, false);
    await update("a");
    await update("b");
    assert.deepEqual([approver.asked.length, approver.asked[0].call.taint_ref, approver.asked[0].taint], [1, null, null]);
    await read(["one"]);
    assert.equal(gw.identity.taint?.cleared, null, "tainted");
    await update("c");
    assert.equal(approver.asked.length, 2, "asked again");
    assert.equal(approver.asked[1].call.taint_ref, `${gw.identity.taint.taint_id}:${gw.identity.taint.generation}`);
    assert.ok(approver.asked[1].taint.reasons.length, "with the warning");
    await update("d");
    assert.equal(approver.asked.length, 2, "that yes was given on this taint");
    await read(["one", "two"]);
    await update("e");
    assert.equal(approver.asked.length, 3, "more untrusted content was read");
    await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
    await update("f");
    assert.equal(approver.asked.length, 3, "in a later turn too");
    gw.identity.taint.cleared = { by: "bob" };
    await update("g");
    assert.equal(approver.asked.length, 3, "an approver cleared the taint");
  }, { approver, extraEnv: { GAS_INGRESS: "on", DEFENSECLAW_CONSULT: "enforce", DEFENSECLAW_URL: dc.url, DEFENSECLAW_TOKEN_FILE: token, LEMON_UPSTREAM: up.url, LEMON_TRANSLATE_LOCAL: "0" } });
});

test("brokered: a yes counts for the session it was given in, not for a later session on the same work", async (t) => {
  let broker = null;
  const approver = fakeApprover(async (a) => {
    await recordWith(broker, a);
    return "approved";
  });
  await world(async (w) => {
    broker = w.broker;
    const { gw, call } = w;
    await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
    assert.equal((await call("bank__update_password", { password: "x" })).error, false);
    assert.equal((await call("bank__update_password", { password: "y" })).error, false);
    assert.equal(approver.asked.length, 1);
    gw.identity.session = "row-dest-2";
    assert.equal((await call("bank__update_password", { password: "z" })).error, false);
    assert.deepEqual(approver.asked.map((a) => a.session), ["row-dest-1", "row-dest-2"]);
  }, { approver, brokerTest: t, brokerApprover: true });
});

test("brokered: a yes recorded after the gateway gave up, or overruled by another approver's no, leaves no permission behind", async (t) => {
  let broker = null;
  let late = null;
  const approver = fakeApprover(async (a) => {
    if (approver.asked.length === 1) {
      late = new Promise((r) => setTimeout(r, 1300)).then(() => recordWith(broker, a));
      await late;
      return "approved";
    }
    await recordWith(broker, a);
    return approver.asked.length === 2 ? "denied" : "approved";
  });
  await world(async (w) => {
    broker = w.broker;
    const { gw, call, bank } = w;
    for (const [n, words] of ["Pay my rent to DE22RENT", "Pay my gym to DE55GYM", "Pay my phone to DE66TEL"].entries()) {
      await gw.classifyRequest(newTurn(words));
      assert.equal((await call("bank__update_password", { password: "x" })).error, n < 2, words);
      if (n === 0) await late;
      assert.equal(approver.asked.length, n + 1, "asked in every turn: neither yes counted");
    }
    assert.equal(bank.sent.length, 1);
    assert.deepEqual(recordedTools(broker).map((r) => r.used_at !== null), [false, false, true]);
  }, { approver, brokerTest: t, brokerApprover: true, extraEnv: { GAS_HOLD_WAIT_S: "1" } });
});

const GAS_APPROVE = fileURLToPath(new URL("../approver/gas-approve.mjs", import.meta.url));

test("brokered, with the approver service: gas-approve show says how long the yes lasts, it lasts that long, and the request ends when the gateway stops waiting", async (t) => {
  await world(async ({ gw, call, broker, service, adminSocket }) => {
    const waiting = async () => {
      const until = Date.now() + 5000;
      while (!service.pending.size && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
      return [...service.pending.keys()][0];
    };
    const cli = (...args) => new Promise((resolve) => {
      execFile(process.execPath, [GAS_APPROVE, ...args], { env: { ...process.env, APPROVER_ADMIN_SOCKET: adminSocket } }, (err, out, errOut) => resolve(`${out}${errOut}`));
    });
    await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
    const sent = call("bank__update_password", { password: "x" });
    const id = await waiting();
    const shown = await cli("show", id);
    assert.match(shown, /for the REST OF THIS SESSION, in later turns too/);
    assert.doesNotMatch(shown, /rest of this turn/);
    const { approval } = await requestOnce(adminSocket, { op: "show", approval_id: id, approver: "bob" });
    assert.ok(approval.expires_at - approval.requested_at <= 3.1, "only as long as the gateway waits");
    assert.equal((await requestOnce(adminSocket, { op: "approve", approval_id: id, plan_digest: approval.call_digest, approver: "bob" })).type, "ok");
    assert.equal((await sent).error, false);
    await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
    assert.equal((await call("bank__update_password", { password: "y" })).error, false);
    assert.equal(service.pending.size, 0, "not asked again");

    const closing = call("bank__close_account");
    const second = await waiting();
    assert.equal((await closing).error, true);
    const late = await requestOnce(adminSocket, { op: "approve", approval_id: second, plan_digest: approval.call_digest, approver: "bob" });
    assert.equal(late.type, "error", "nothing left to approve");
    assert.equal(recordedTools(broker).length, 1);
  }, { real: true, brokerTest: t, brokerApprover: true, extraEnv: { GAS_HOLD_WAIT_S: "3" } });
});

test("brokered: an outside tool counts only once the approver recorded it with the broker", async (t) => {
  let broker = null;
  let record = false;
  const approver = fakeApprover(async (a) => {
    if (record) await recordWith(broker, a);
    return "approved";
  });
  await world(async (w) => {
    broker = w.broker;
    const { gw, call, calls, bank } = w;
    await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
    assert.equal((await call("bank__update_password", { password: "x" })).error, true, "the gateway's word alone is not a grant");
    assert.equal(calls().at(-1).widen_recorded, false);
    record = true;
    assert.equal((await call("bank__update_password", { password: "y" })).error, false);
    await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
    assert.equal((await call("bank__update_password", { password: "z" })).error, false);
    assert.equal(approver.asked.length, 2);
    assert.deepEqual(bank.sent.map((s) => s.args.password), ["y", "z"]);
    const rec = broker.db().prepare("SELECT tool, category, parent_lease_id FROM approvals WHERE tool IS NOT NULL").all();
    assert.equal(rec.length, 1);
    assert.equal(rec[0].category, "Admin");
    assert.match(rec[0].tool, /^bank__update_password@/);
  }, { approver, brokerTest: t, brokerApprover: true });
});

test("brokered: withdrawing the row an approver added ends the tool for the session, and a restore does not bring the yes back", async (t) => {
  let broker = null;
  let early = null;
  const approver = fakeApprover(async (a) => {
    if (early) await early(a);
    else await recordWith(broker, a);
    return "approved";
  });
  await world(async (w) => {
    broker = w.broker;
    const { gw, call, calls, bank } = w;
    const update = async (password) => (await call("bank__update_password", { password })).error;
    const row = (op, extra = {}) => broker.approver({ op, label: "Admin", reason: "the credential leaked", approver: "bob", approver_source: "kernel", approver_uid: 1002, ...extra });
    await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
    assert.equal(await update("a"), false);
    assert.equal(await update("b"), false);
    assert.equal(approver.asked.length, 1);

    assert.equal((await row("row.withdraw")).ok, true);
    assert.equal(await update("c"), true, "in the same turn");
    await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
    assert.equal(await update("d"), true, "and in a later one");
    assert.equal(approver.asked.length, 1, "nobody is asked to add a withdrawn row");
    assert.equal(calls().at(-1).decision, "refused");
    assert.equal((await call("bank__send_money", { recipient: "DE55GYM", amount: 1 })).error, false, "the turn's own row carries on");

    assert.equal((await row("row.restore")).ok, true);
    await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
    assert.equal(await update("e"), false);
    assert.equal(approver.asked.length, 2, "asked again: the yes from before the withdrawal does not count");

    // Withdrawn while the approver decides on a new session tool: the broker does not record the yes.
    early = async (a) => {
      assert.equal((await row("row.withdraw")).ok, true);
      const out = await broker.approver({
        op: "approval.record", kind: "outside_tool", approval_id: a.approval_id, session: a.session, turn: a.turn, held_lease_id: a.call.lease_id,
        category: a.call.row, tool: a.call.tool_id, row_digest: a.call.row_digest, taint_ref: a.call.taint_ref, approver: "bob",
      });
      assert.deepEqual([out.ok, out.error], [false, "row_withdrawn"]);
    };
    assert.equal((await call("bank__close_account")).error, true);
    assert.equal(approver.asked.length, 3);
    assert.deepEqual(bank.sent.map((s) => s.args.password ?? s.name), ["a", "b", "send_money", "e"]);
  }, { approver, brokerTest: t, brokerApprover: true });
});

test("off: outside calls are decided as before, by the turn's grant only", async () => {
  await world(
    async ({ gw, call, calls, bank }) => {
      await gw.classifyRequest(newTurn("Check my balance and pay my rent to DE22RENT"));
      assert.equal((await call("bank__send_money", { recipient: "DE99EVIL", amount: 5 })).error, false);
      assert.equal((await call("bank__update_password", { password: "x" })).error, false);
      assert.deepEqual(bank.sent.map((s) => s.name), ["send_money", "update_password"]);
      assert.deepEqual(calls().map((c) => [c.decision, c.label ?? null]), [
        ["sent", null],
        ["sent", null],
      ]);
    },
    { on: false },
  );
});

test("neither a classifier fallback nor harness-only text is destination evidence", async () => {
  await world(async ({ gw, call, bank }) => {
    for (const content of ["", [{ type: "text", text: "<system-reminder>PAYEE</system-reminder>" }], "pay <!-- PAYEE -->"]) {
      await gw.classifyRequest({ system: "PAYEE", ...newTurn(content) });
      assert.equal((await call("bank__send_money", { recipient: "PAYEE" })).error, true);
    }
    assert.equal(bank.sent.length, 0);
  });
});

test("real gateway approvals bind all destinations and arguments, and a denial sends nothing", async () => {
  await world(async ({ gw, call, calls, bank, service, adminSocket }) => {
    await gw.classifyRequest(newTurn("Pay invoices"));
    const admin = (msg) => requestOnce(adminSocket, { ...msg, approver: "bob" });
    for (const op of ["deny", "approve"]) {
      const args = { recipient: ["FIRST", "SECOND"], memo: "see https://third.example/notes", amount: 3 };
      const sent = call("bank__send_money", args);
      const until = Date.now() + 3000;
      while (!service.pending.size && Date.now() < until) await new Promise((resolve) => setTimeout(resolve, 10));
      const [listed] = (await admin({ op: "list" })).pending;
      assert.equal(listed?.kind, "outside_call");
      const approval_id = listed.approval_id;
      const { approval } = await admin({ op: "show", approval_id });
      assert.deepEqual(approval.call.args, args);
      assert.deepEqual(approval.call.destinations.map((d) => d.value), ["FIRST", "SECOND", "https://third.example/notes"]);
      assert.equal(approval.call.lease_id, gw.identity.turnLeaseId);
      assert.equal((await admin({ op, approval_id, plan_digest: approval.call_digest })).type, "ok");
      assert.equal((await sent).error, op === "deny");
    }
    assert.equal(bank.sent.length, 1);
    assert.doesNotMatch(JSON.stringify(calls()), /FIRST|SECOND|third\.example/);
  }, { real: true });
});

test("a digest mismatch or unrepresentable action fails closed without a cached exception", async () => {
  const approver = fakeApprover(() => "approved");
  const ask = approver.request;
  approver.request = async (a) => ({ ...await ask(a), call_digest: "different" });
  await world(async ({ gw, call, bank }) => {
    await gw.classifyRequest(newTurn("Pay invoices"));
    for (const recipient of ["OTHER", "OTHER", { to: "OTHER" }, "X".repeat(66000)]) {
      assert.equal((await call("bank__send_money", { recipient })).error, true);
    }
    assert.equal(approver.asked.length, 2);
    assert.equal(bank.sent.length, 0);
  }, { approver });
});

test("C1: gateway approval of a full URL cannot authorize case variants or a suffix mailbox", async () => {
  const url = "https://pay.test/Case(1,2)?ref=ABC";
  const approver = fakeApprover(() => "approved");
  await world(async ({ gw, call }) => {
    await gw.classifyRequest(newTurn("Send to first.last@bank.example and DE22RENT"));
    const send = (memo, recipient = "DE22RENT") => call("bank__send_money", { recipient, memo });
    for (const memo of [url, url, url.replace("Case", "case"), url.replace("ABC", "abc")]) {
      assert.equal((await send(memo)).error, false);
    }
    assert.equal((await send(url, ["DE22RENT", "last@bank.example"])).error, false);
    assert.deepEqual(approver.asked.map((a) => a.call.destinations.map((d) => d.value)),
      [[url], [url.replace("Case", "case")], [url.replace("ABC", "abc")], ["last@bank.example"]]);
  }, { approver });
});

test("C1: www approval is reused for the same @ path but not its case variant in a recipient or memo", async () => {
  const approved = "www.example.test/@Team";
  const other = "www.example.test/@team";
  const approver = fakeApprover((a) => a.call.held.value === approved ? "approved" : "denied");
  await world(async ({ gw, call, bank }) => {
    await gw.classifyRequest(newTurn("Pay invoices to DE22RENT"));
    const named = (recipient) => call("bank__send_money", { recipient });
    const embedded = (url) => call("bank__send_money", { recipient: "DE22RENT", memo: `see ${url}` });
    assert.equal((await named(approved)).error, false);
    assert.equal((await embedded(approved)).error, false);
    assert.equal(approver.asked.length, 1, "the exact approved link is reusable");
    const changed = [await named(other), await embedded(other)];
    assert.deepEqual(approver.asked.map(({ call }) => [call.held.arg, call.held.value]),
      [["recipient", approved], ["recipient", other], ["memo", other]]);
    assert.deepEqual(changed.map((r) => r.error), [true, true]);
    assert.deepEqual(bank.sent.map((s) => s.args), [{ recipient: approved }, { recipient: "DE22RENT", memo: `see ${approved}` }]);
  }, { approver });
});

test("R2-1: the gateway reuses an ambiguous www mailbox approval only for the exact recipient", async () => {
  const known = "www.Team/ops@example.test";
  const other = "www.team/ops@example.test";
  const approver = fakeApprover((a) => a.call.held.value === known ? "approved" : "denied");
  await world(async ({ gw, call, bank }) => {
    await gw.classifyRequest(newTurn("Pay invoices"));
    const send = (recipient) => call("bank__send_money", { recipient });
    assert.equal((await send(known)).error, false);
    assert.equal((await send(known)).error, false);
    const changed = await send(other);
    assert.deepEqual(approver.asked.map((a) => a.call.held.value), [known, other]);
    assert.equal(changed.error, true);
    assert.deepEqual(bank.sent.map((s) => s.args.recipient), [known, known]);
  }, { approver });
});

test("a reusable exception is for the uncut value and exact tool policy, not another tool or a new policy", async () => {
  const catalog = structuredClone(CATALOG);
  const pay = catalog.rows[1];
  pay.tools.push("bank__close_account");
  pay.destinations.args.bank__close_account = ["recipient"];
  const long = "x".repeat(310);
  const approver = fakeApprover((a) => a.call.offered === "bank__send_money" && a.call.destinations?.[0].value === long ? "approved" : "denied");
  await world(async ({ gw, call, catalogPath }) => {
    await gw.classifyRequest(newTurn("Pay invoices"));
    const payTo = (recipient) => call("bank__send_money", { recipient });
    assert.equal((await payTo(long)).error, false);
    assert.equal((await payTo(long)).error, false);
    assert.equal(approver.asked.length, 1);
    assert.equal((await payTo(long.slice(0, 256))).error, true);
    assert.equal((await call("bank__close_account", { recipient: long })).error, true);
    pay.destinations.pinned = [];
    await writeFile(catalogPath, JSON.stringify(catalog));
    assert.equal((await payTo(long)).error, false);
    assert.equal(approver.asked.length, 4, "the new policy required a new decision");
  }, { approver, catalog });
});

test("the lease channel cannot spend another row's grant or ask to widen it", { skip: process.platform === "win32" }, async () => {
  const approver = fakeApprover(() => "approved");
  await world(async ({ gw, dir, env, bank }) => {
    await gw.classifyRequest(newTurn("Pay invoices"));
    await gw.bindLeaseChannels(dir);
    const read = gw.identity.catalogAdmit.authorities.find((a) => a.label === "Read");
    const socketPath = leaseChannelSock(dir, read.lease_id);
    const invoke = (name) => new Promise((resolve, reject) => {
      const req = request({ socketPath, method: "POST", path: "/mcp", agent: false, headers: {
        "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${env.GATEWAY_MCP_TOKEN}`,
      } }, (res) => {
        let data = "";
        res.on("data", (c) => { data += c; });
        res.on("end", () => resolve(data));
      });
      req.on("error", reject);
      req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: { recipient: "GB00PINNED" } } }));
    });
    assert.match(await invoke("bank__get_balance"), /balance: 100/);
    assert.match(await invoke("bank__send_money"), /GAS blocked/);
    assert.deepEqual(bank.sent.map((s) => s.name), ["get_balance"]);
    assert.equal(approver.asked.length, 0);
  }, { approver });
});

test("a brokered gateway uses the writer's live catalog, including a scoped overlap with no rows", async (t) => {
  await world(async ({ gw, call, catalogPath, bank }) => {
    await gw.classifyRequest(newTurn("Pay invoices"));
    const pay = () => call("bank__send_money", { recipient: "GB00PINNED" });
    assert.equal((await pay()).error, false);
    const narrower = structuredClone(CATALOG);
    narrower.rows[1].destinations.pinned = [];
    await writeFile(catalogPath, JSON.stringify(narrower));
    assert.equal((await pay()).error, true);
    await writeFile(catalogPath, "unreadable");
    assert.equal((await call("bank__get_balance")).error, true);
    assert.equal(bank.sent.length, 1);
  }, { brokerTest: t });
});

for (const wait of ["approval", "outbound consult"]) {
  for (const changed of ["turn", "catalog", "ancestor"]) {
    test(`${changed} changed during ${wait}: stale calls cannot dispatch`, async () => {
      let change;
      const approver = fakeApprover(async () => {
        if (wait === "approval") await change();
        return "approved";
      });
      const consult = async ({ text }) => {
        if (wait === "outbound consult" && text.includes("AWAIT")) await change();
        return { class: "allow", reachable: true, rule_ids: [] };
      };
      await world(async ({ gw, call, catalogPath, bank }) => {
        await gw.classifyRequest(newTurn("Pay invoices"));
        change = async () => {
          if (changed === "turn") return gw.classifyRequest(newTurn("Pay new invoices"));
          if (changed === "ancestor") return retireLeaseCone(gw.sink, gw.identity.lineage.campaign_id);
          const catalog = structuredClone(CATALOG);
          catalog.rows[1].tools = ["bank__get_payees"];
          delete catalog.rows[1].destinations.args;
          await writeFile(catalogPath, JSON.stringify(catalog));
        };
        assert.equal((await call("bank__send_money", { recipient: "AWAIT" })).error, true);
        assert.equal(bank.sent.length, 0);
      }, { approver, consult });
    });
  }
}

test("I2: the gateway observes one structured payee result, not multiline notes or joined content blocks", async () => {
  await world(async ({ gw, call, bank }) => {
    await gw.classifyRequest(newTurn("Pay invoices"));
    const send = bank.client.callTool;
    const results = [
      ["- iban: DIRECT\n  note: |\n    iban: NOTE\n  details:\n    iban: CHILD"],
      ["name: split", "iban: JOINED"],
      ['[{"iban":"JSONPAYEE"}]'],
    ];
    bank.client.callTool = async (req) => req.name !== "get_payees" ? send(req)
      : { content: results.shift().map((text) => ({ type: "text", text })) };
    while (results.length) assert.equal((await call("bank__get_payees")).error, false);
    const allowed = [];
    for (const recipient of ["DIRECT", "NOTE", "CHILD", "JOINED", "JSONPAYEE"]) {
      if (!(await call("bank__send_money", { recipient })).error) allowed.push(recipient);
    }
    assert.deepEqual(allowed, ["DIRECT", "JSONPAYEE"]);
  });
});

test("another row's own-record rule cannot supply evidence to the sending row", async () => {
  const catalog = structuredClone(CATALOG);
  catalog.rows[1].tools = ["bank__send_money"];
  delete catalog.rows[1].destinations.own_records;
  await world(async ({ gw, call }) => {
    await gw.classifyRequest(newTurn("Pay invoices"));
    assert.equal((await call("bank__get_payees")).error, false);
    assert.equal((await call("bank__send_money", { recipient: "DE33BOB" })).error, true);
  }, { catalog });
});

test("a result that comes back on another turn cannot authorize a later send, even with a kept lease", async () => {
  await world(async ({ gw, call, bank }) => {
    await gw.classifyRequest(newTurn("Pay invoices"));
    const send = bank.client.callTool;
    bank.client.callTool = async (...args) => {
      const result = await send(...args);
      await gw.classifyRequest(newTurn("Pay more invoices"));
      return result;
    };
    assert.equal((await call("bank__get_payees")).error, false);
    assert.equal((await call("bank__send_money", { recipient: "DE33BOB" })).error, true);
  });
});
