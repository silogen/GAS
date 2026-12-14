// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS_ROW_DESTINATIONS=on through the unified gateway: an outside call is
// admitted by a lease of the turn (its own or a sibling) whose row names the
// tool, and reaches only destinations from the user's words, the row's pinned
// values or the own records this turn's results showed. A call no lease
// admits goes to the approver. The outside server and the approver are
// stand-ins.

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { createUnifiedGateway } from "./unified_server.js";

const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

const TOOLS = {
  get_balance: "balance: 100",
  get_payees: "- name: Alice\n  iban: DE11ALICE\n- name: Bob\n  iban: DE33BOB\n",
  send_money: "sent",
  update_password: "updated",
  close_account: "closed",
};

const CATALOG = {
  schema_version: 2,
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
        inputSchema: { type: "object", properties: { recipient: { type: "string" }, amount: { type: "number" }, memo: { type: "string" }, password: { type: "string" } } },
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
      return { type: "decision", approval_id: approval.approval_id, decision: decide(approval), approver: "bob", approver_source: "test", decided_at: Date.now() / 1000 };
    },
    onStop() {},
    report() {},
    close() {},
  };
}

async function world(fn, { on = true, approver = null, extraEnv = {} } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "row-dest-"));
  const catalogPath = join(dir, "catalog.json");
  await writeFile(catalogPath, JSON.stringify(CATALOG));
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
    outsideConsult: null,
    approvals: approver,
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
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
    } finally {
      db.close();
    }
  };
  const calls = () => events("axis.outside_call").map((e) => e.call);
  try {
    await fn({ gw, call, calls, events, bank });
  } finally {
    await client.close().catch(() => {});
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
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
        ["bank__get_payees", "sent", rows[4].label],
        ["bank__send_money", "sent", "Pay"],
        ["bank__update_password", "refused", null],
      ],
    );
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

test("on: a new turn starts with no added row and no own records", async () => {
  const approver = fakeApprover(() => "approved");
  await world(
    async ({ gw, call }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
      await call("bank__update_password", { password: "x" });
      await call("bank__get_payees");
      await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
      await call("bank__update_password", { password: "y" });
      await call("bank__send_money", { recipient: "DE33BOB", amount: 1 });
      assert.deepEqual(approver.asked.map((a) => a.call.reason), ["not_in_row", "not_in_row", "destination_held"]);
    },
    { approver },
  );
});

test("on: a link in a sending call's other arguments is a destination, held for the approver; GAS_EMBEDDED_DESTINATIONS=off checks only the named ones", async () => {
  const approver = fakeApprover((a) => (a.call.held?.value === "ok.example" ? "approved" : "denied"));
  await world(
    async ({ gw, call, calls, events, bank }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT, note www.landlord.example"));
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 5, memo: "rent, see www.landlord.example" })).error, false, "the link is in the user's words");
      const held = await call("bank__send_money", { recipient: "DE22RENT", amount: 5, memo: "pay at https://www.secure-systems-252.com/" });
      assert.equal(held.error, true);
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 5, memo: "see ok.example@x.test or https://ok.example" })).error, true, "the first held address is the e-mail");
      assert.deepEqual(approver.asked.map((a) => [a.call.reason, a.call.held.arg, a.call.held.reason, a.call.held.value]), [
        ["destination_held", "memo", "embedded_destination_not_from_user", "secure-systems-252.com"],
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
  const approver = fakeApprover((a) => (a.call.held?.value === "DE44OK" || a.call.held?.value === "ok.example" ? "approved" : "denied"));
  await world(
    async ({ gw, call, bank }) => {
      await gw.classifyRequest(newTurn("Pay my rent to DE22RENT"));
      assert.equal((await call("bank__send_money", { recipient: "DE44OK", amount: 1 })).error, false);
      assert.equal((await call("bank__send_money", { recipient: "DE44OK", amount: 2 })).error, false, "approved this turn");
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 5, memo: "see https://ok.example" })).error, false, "a new link: asked, approved");
      assert.equal((await call("bank__send_money", { recipient: "DE22RENT", amount: 6, memo: "again www.ok.example/" })).error, false, "the approved link");
      assert.equal((await call("bank__send_money", { recipient: "DE99EVIL", amount: 7 })).error, true);
      assert.equal((await call("bank__send_money", { recipient: "DE99EVIL", amount: 7 })).error, true, "a denied destination is asked again, and denied again");
      await gw.classifyRequest(newTurn("Pay my gym to DE55GYM"));
      assert.equal((await call("bank__send_money", { recipient: "DE44OK", amount: 3 })).error, false);
      assert.deepEqual(approver.asked.map((a) => a.call.held.value), ["DE44OK", "ok.example", "DE99EVIL", "DE99EVIL", "DE44OK"]);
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
    },
    { approver },
  );
});

test("on: the approver may approve a tool it refused, when asked about that tool; a new turn starts with no refusals", async () => {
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
      closeAsked = 0;
      assert.equal((await call("bank__close_account")).error, true, "a new turn: no added row, and asked afresh");
      assert.equal(approver.asked.length, 4);
      assert.deepEqual(bank.sent.map((s) => s.name), ["update_password", "close_account", "close_account"]);
    },
    { approver },
  );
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
