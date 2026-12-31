// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The approver end to end through the unified gateway: a held turn is
// submitted on the gateway socket, decided on the admin socket, and the
// decision lands as a lease (or doesn't) and as axis.approval.* rows.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { statSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import net from "node:net";
import { createServer } from "node:http";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { askSessionDoor, holdLine } from "./session_door.js";
import { approvalClientFromEnv } from "./approval_client.js";
import { COMMAND_CHARS, PAGES_BYTES, startApprover } from "../approver/server.js";
import { readLines, requestOnce, send } from "../approver/protocol.js";
import { hasUnshown, shown } from "../approver/show.js";
import { canonicalJson } from "../shared/canonical_json.js";
import { defaultCatalogPath, shippedCatalogPath } from "../shared/catalog.js";
import { __setLayaLoaderForTests } from "../shared/laya_selector.js";
import { startFakeAnthropic } from "../shared/testing/fake_anthropic.js";
import { selectLayers, traceDag } from "../shared/trace_dag.js";

const GAS_APPROVE = fileURLToPath(new URL("../approver/gas-approve.mjs", import.meta.url));

const ipc = (dir, name) =>
  process.platform === "win32" ? `\\\\.\\pipe\\gas-test-${randomUUID().slice(0, 8)}-${name}` : join(dir, `${name}.sock`);
const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

async function waitFor(pred, ms = 2000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 10));
  }
}

async function withApprover(
  fn,
  { timeoutS = 30, env: extraEnv = {}, approverOpts = {}, prepare = null, gwOpts = {} } = {},
) {
  const dir = await mkdtemp(join(tmpdir(), "approver-"));
  const prepared = prepare ? await prepare(dir) : {};
  const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin") };
  const logPath = join(dir, "decisions.jsonl");
  const approver = await startApprover({
    gatewaySocket: sockets.gateway,
    adminSocket: sockets.admin,
    timeoutS,
    logPath,
    ...approverOpts,
  });
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `appr-${randomUUID().slice(0, 8)}`,
    AXIS_USER: "alice",
    GAS_SELECTOR: "keyword",
    APPROVER_GATEWAY_SOCKET: sockets.gateway,
    GAS_POLICY_ENGINES: "none",
    ...extraEnv,
    ...prepared,
  };
  const gw = createUnifiedGateway({ env, exec: okExec, ...gwOpts });
  const admin = (msg) => requestOnce(sockets.admin, { approver: "bob", ...msg });
  const approvalRows = () => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const rows = db
      .prepare("SELECT event, data FROM events WHERE event LIKE 'axis.approval.%' ORDER BY id")
      .all()
      .map((r) => ({ event: r.event, ...JSON.parse(r.data).approval }));
    db.close();
    return rows;
  };
  try {
    await fn({ gw, env, approver, admin, sockets, approvalRows, logPath });
  } finally {
    await gw.close();
    await approver.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("approved: the held turn's WriteCapable child is minted and recorded with approver and latency", async () => {
  await withApprover(async ({ gw, approver, admin, approvalRows, logPath }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    assert.equal((await gw.runTool("echo before")).event.envelope, "ReadOnly");
    await waitFor(() => approver.pending.size === 1);

    const listed = await admin({ op: "list" });
    const held = listed.pending[0];
    assert.equal(held.envelope, "WriteCapable");
    assert.deepEqual(held.labels, ["Remediation"]);

    assert.deepEqual(await admin({ op: "approve", approval_id: held.approval_id }), { type: "ok", approver: "bob" });
    await waitFor(() => approver.pending.size === 0);
    await gw.approvalsSettled();

    const after = await gw.runTool("echo after");
    assert.equal(after.event.envelope, "WriteCapable");
    const [pending, decided] = approvalRows();
    assert.equal(pending.event, "axis.approval.pending");
    assert.equal(decided.event, "axis.approval.decided");
    assert.equal(decided.outcome, "approved");
    // No readPeer, as on Windows: the approver is the name the client sent.
    assert.equal(decided.approver, "bob");
    assert.equal(decided.approver_uid, null);
    assert.equal(decided.approver_source, "claimed");
    assert.equal(decided.lease_id, after.event.lease_id);
    assert.ok(decided.latency_ms >= 0);
    const log = readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(log.map((e) => e.type), ["pending", "decision"]);
  });
});

test("with the llm selector, an edit request runs as the row the model named says, with no hold and no LAYA", async () => {
  const selector = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ labels: ["Development"] }) } }] }));
    });
  });
  await new Promise((r) => selector.listen(0, "127.0.0.1", r));
  __setLayaLoaderForTests(async () => assert.fail("the llm selector does not ask LAYA"));
  const doorAt =
    process.platform === "win32"
      ? `\\\\.\\pipe\\gas-test-door-${randomUUID().slice(0, 8)}`
      : join(tmpdir(), `gas-door-${randomUUID().slice(0, 8)}.sock`);
  const sessionDoor = {
    readPeer: () => ({ uid: 1001, gid: 1001, pid: 4242 }),
    lookupAccount: (uid) => (uid === 1001 ? { name: "alice", uid } : null),
  };
  try {
    const env = {
      GAS_SELECTOR: "llm",
      AXIS_SELECTOR_URL: `http://127.0.0.1:${selector.address().port}`,
      AXIS_CATALOG: shippedCatalogPath("interactive"),
      GATEWAY_SESSION_DOOR: doorAt,
      GAS_LAYOUT: "user",
    };
    await withApprover(async ({ gw, approver, approvalRows }) => {
      await gw.door.listen();
      assert.equal((await askSessionDoor(gw.door.path, { start: true })).status, 200);
      await gw.classifyRequest(newTurn("in src/parse.js, change the off-by-one in readHeader"));
      assert.equal((await gw.runTool("echo now")).event.envelope, "ExecuteLocal");
      await gw.approvalsSettled();
      assert.equal(approver.pending.size, 0);
      assert.equal(holdLine((await askSessionDoor(gw.door.path)).body.held), "no turn is held for approval");
      assert.deepEqual(approvalRows(), []);
    }, { env, gwOpts: { sessionDoor } });
  } finally {
    __setLayaLoaderForTests(null);
    await new Promise((r) => selector.close(r));
  }
});

test("a turn's approval rows link to the root span of that turn, and the trace DAG puts them under it in the authority layer", async () => {
  const api = await startFakeAnthropic();
  const upstream = { LEMON_UPSTREAM: api.url, LEMON_TRANSLATE_LOCAL: "0", DEVICE_SAMPLE_INTERVAL_MS: "0" };
  try {
    await withApprover(
      async ({ gw, env, approver, admin }) => {
        await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
        try {
          const res = await fetch(`http://127.0.0.1:${gw.httpServer.address().port}/v1/messages`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ model: "m", max_tokens: 16, messages: [{ role: "user", content: "apply the fix and patch the production file" }] }),
          });
          await res.text();
          assert.equal(res.status, 200);
          await waitFor(() => approver.pending.size === 1);
          const [held] = (await admin({ op: "list" })).pending;
          await admin({ op: "approve", approval_id: held.approval_id });
          await waitFor(() => approver.pending.size === 0);
          await gw.approvalsSettled();
        } finally {
          await new Promise((r) => gw.httpServer.close(r));
        }

        const db = new Database(env.AUDIT_DB, { readonly: true });
        try {
          const rows = (event) => db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
          const [turn] = rows("llm.turn_classified");
          assert.ok(turn?.trace_id && turn.parent_span_id, "the proxied turn has a trace and a root span");
          const root = [{ trace_id: turn.trace_id, span_id: turn.parent_span_id, attributes: { "gas.link.type": "for_turn" } }];
          assert.deepEqual(rows("axis.approval.pending")[0].links, root);
          assert.deepEqual(rows("axis.approval.decided")[0].links, root);

          const dag = traceDag(db);
          const approvals = dag.edges.filter((e) => e.kind === "approval");
          assert.equal(approvals.length, 2);
          assert.ok(approvals.every((e) => e.from === `T:${env.AXIS_SESSION}:${turn.trace_id}` && e.span === "agree"));
          assert.ok(approvals.every((e) => dag.nodes.find((n) => n.id === e.to).layer === "authority"));
          const work = selectLayers(dag, ["work"]);
          assert.equal(work.nodes.some((n) => n.layer === "authority"), false);
          const layer = new Map(dag.nodes.map((n) => [n.id, n.layer]));
          const workEdges = dag.edges.filter((e) => layer.get(e.from) === "work" && layer.get(e.to) === "work");
          assert.deepEqual(work.edges, workEdges, "leaving the authority out leaves every edge of the work");
        } finally {
          db.close();
        }
      },
      { env: upstream },
    );
  } finally {
    await api.close();
  }
});

/** A selector endpoint that names `labels` for every request, for fn's port. */
async function withLlmSelector(labels, fn) {
  const selector = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ labels }) } }] }));
    });
  });
  await new Promise((r) => selector.listen(0, "127.0.0.1", r));
  try {
    return await fn(selector.address().port);
  } finally {
    await new Promise((r) => selector.close(r));
  }
}

test("with the llm selector, a row that needs approval named beside one that mints is held in that turn, and no approver is asked", async () => {
  await withLlmSelector(["Testing", "Remediation"], (port) =>
    withApprover(async ({ gw, approver, approvalRows }) => {
      await gw.classifyRequest(newTurn("run the tests, then patch the production file"));
      assert.equal((await gw.runTool("echo now")).event.envelope, "ExecuteLocal");
      const authorities = gw.identity.catalogAdmit?.authorities ?? [];
      const remediation = authorities.find((a) => a.label === "Remediation");
      assert.deepEqual([remediation?.mint, remediation?.reason], [false, "catalog_require_approval"]);
      await gw.approvalsSettled();
      assert.equal(approver.pending.size, 0);
      assert.deepEqual(approvalRows(), []);
      assert.equal(gw.identity.held ?? null, null);
    }, { env: { GAS_SELECTOR: "llm", AXIS_SELECTOR_URL: `http://127.0.0.1:${port}`, AXIS_CATALOG: defaultCatalogPath() } }),
  );
});

test("with the llm selector, a turn of two rows that need approval asks for both at once, and approved mints both", async () => {
  await withLlmSelector(["Remediation", "Publish"], (port) =>
    withApprover(async ({ gw, approver, admin }) => {
      await gw.classifyRequest(newTurn("patch the production file and push the fix"));
      assert.equal((await gw.runTool("echo before")).event.envelope, "ReadOnly");
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.equal(held.envelope, "WriteCapable");
      assert.deepEqual([...held.labels].sort(), ["Publish", "Remediation"]);
      assert.deepEqual(await admin({ op: "approve", approval_id: held.approval_id }), { type: "ok", approver: "bob" });
      await gw.approvalsSettled();
      assert.equal((await gw.runTool("echo after")).event.envelope, "WriteCapable");
      const minted = (gw.identity.catalogAdmit?.authorities ?? []).filter((a) => a.mint).map((a) => a.label);
      for (const label of ["Remediation", "Publish"]) assert.ok(minted.includes(label), `${label} is minted: ${minted}`);
    }, { env: { GAS_SELECTOR: "llm", AXIS_SELECTOR_URL: `http://127.0.0.1:${port}`, AXIS_CATALOG: defaultCatalogPath() } }),
  );
});

test("the approver refuses a request whose labels it cannot show whole, rather than cut them", async () => {
  await withApprover(async ({ sockets, approver }) => {
    const ask = (labels) =>
      requestOnce(sockets.gateway, { op: "request", approval: { approval_id: randomUUID(), session: "s", turn: 1, envelope: "WriteCapable", labels } });
    const rows = (n) => Array.from({ length: n }, (_, i) => `Row${i}`);
    assert.match((await ask(rows(9))).error, /labels are shown whole: at most 8, each at most 64 characters/);
    assert.match((await ask(["x".repeat(65)])).error, /labels are shown whole/);
    assert.match((await ask([""])).error, /labels are shown whole/);
    assert.equal(approver.pending.size, 0);
    assert.equal((await ask(rows(8))).type, "queued");
    assert.deepEqual([...approver.pending.values()][0].approval.labels, rows(8));
  });
});

test("with the llm selector, a turn with more rows that need approval than an approver is shown is held, never asked in part", async () => {
  const dir = await mkdtemp(join(tmpdir(), "many-rows-"));
  const catalog = JSON.parse(readFileSync(shippedCatalogPath("interactive"), "utf8"));
  const publish = catalog.rows.find((r) => r.label === "Publish");
  const named = ["Publish"];
  for (let i = 2; i <= 9; i++) {
    catalog.rows.push({ ...publish, role_id: catalog.rows.length, label: `Publish${i}` });
    named.push(`Publish${i}`);
  }
  const catalogPath = join(dir, "catalog.json");
  writeFileSync(catalogPath, JSON.stringify(catalog));
  try {
    await withLlmSelector(named, (port) => withApprover(async ({ gw, approver, approvalRows }) => {
      await gw.classifyRequest(newTurn("push the branch to every remote"));
      const out = await gw.runTool("touch notes.md", deniedWrite);
      assert.equal(out.event.envelope, "ReadOnly");
      assert.match(out.mcpText, /which needs more rows approved than an approver is shown at once \(ask for them in separate turns\): the turn stays ReadOnly\]$/);
      assert.equal(gw.identity.held.state, "too_many_rows");
      assert.match(holdLine(gw.identity.held), /which needs more rows approved than an approver is shown at once: the turn stays ReadOnly/);
      await gw.approvalsSettled();
      assert.equal(approver.pending.size, 0);
      assert.deepEqual(approvalRows(), []);
    }, { env: { GAS_SELECTOR: "llm", AXIS_SELECTOR_URL: `http://127.0.0.1:${port}`, AXIS_CATALOG: catalogPath } }));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a broker to record in, a turn is approved only once the broker recorded it; a held command is not recorded", async () => {
  const records = [];
  let brokerUp = false;
  const recordApproval = async (r) => {
    records.push(r);
    return brokerUp ? { ok: true } : { ok: false, error: "broker_unavailable" };
  };
  await withApprover(
    async ({ gw, approver, admin, logPath, sockets }) => {
      await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
      await gw.runTool("echo before");
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;

      const refused = await admin({ op: "approve", approval_id: held.approval_id });
      assert.match(refused.error, /the broker did not record this approval, so it is still pending \(broker_unavailable\)/);
      assert.equal(approver.pending.size, 1);
      assert.equal((await gw.runTool("echo still")).event.envelope, "ReadOnly");

      brokerUp = true;
      assert.deepEqual(await admin({ op: "approve", approval_id: held.approval_id }), { type: "ok", approver: "bob" });
      await waitFor(() => approver.pending.size === 0);
      await gw.approvalsSettled();
      assert.equal((await gw.runTool("echo after")).event.envelope, "WriteCapable");
      const { decided_at, ...recorded } = records[1];
      assert.ok(decided_at > 0);
      assert.match(held.grant_id, /^sha256:[0-9a-f]{64}$/);
      assert.deepEqual(recorded, {
        approval_id: held.approval_id,
        kind: "turn",
        session: held.session,
        turn: held.turn,
        held_lease_id: held.held_lease_id,
        envelope: "WriteCapable",
        category: "Remediation",
        labels: ["Remediation"],
        grant_id: held.grant_id,
        approver: "bob",
        approver_uid: null,
        approver_source: "claimed",
        approver_role: "approver",
        requester_uid: held.requester.uid,
      });
      const log = readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
      assert.deepEqual(log.map((e) => e.type), ["pending", "unrecorded", "decision"]);

      const socket = net.createConnection(sockets.gateway);
      const replies = [];
      readLines(socket, (m) => replies.push(m));
      socket.on("connect", () =>
        send(socket, { op: "request", approval: { approval_id: "c1", kind: "command", session: "s", command: "git push" } }),
      );
      await waitFor(() => replies.length === 1);
      assert.equal((await admin({ op: "approve", approval_id: "c1" })).type, "ok");
      await waitFor(() => replies.length === 2);
      assert.equal(replies[1].decision, "approved");
      assert.equal(records.length, 2, "a held command is not a turn lease: nothing to record");
      socket.destroy();
    },
    { approverOpts: { recordApproval } },
  );
});

const AMD_RULES = {
  GAS_POLICY_ENGINES: "amd",
  AXIS_POLICY: fileURLToPath(new URL("../platforms/halo/axis-policy-native.yaml", import.meta.url)),
};

// A local rewrite: approval lifts the policy hold only, so an approved
// `git push` would still meet the egress check.
test("a held command waits for the approver; approved, it runs once and its record names the approval", async () => {
  await withApprover(
    async ({ approver, admin, approvalRows, gw }) => {
      const run = gw.runTool("git filter-branch --force HEAD");
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.equal(held.kind, "command");
      assert.equal(held.command, "git filter-branch --force HEAD");
      assert.deepEqual(held.rule_ids, ["AMD-GIT-HISTORY-REWRITE"]);
      await admin({ op: "approve", approval_id: held.approval_id });

      const out = await run;
      const why = JSON.stringify({ block_reason: out.event.block_reason, admission: out.event.admission?.decision, rows: approvalRows() });
      assert.equal(out.ran, true, why);
      assert.equal(out.event.admission.decision, "admit");
      assert.deepEqual(out.event.admission.engine.approval, { approval_id: held.approval_id, approver: "bob" });
      const pending = approvalRows().find((r) => r.event === "axis.approval.pending" && r.kind === "command");
      const decided = approvalRows().find((r) => r.event === "axis.approval.decided" && r.kind === "command");
      assert.equal(pending.command, undefined, "the ledger never gets the command");
      assert.equal(decided.outcome, "ran");
      assert.equal(decided.run_seq, out.event.command.seq);
      assert.equal(decided.seq + 1, out.event.command.seq, "the approved run is its own tool call");
    },
    { env: AMD_RULES },
  );
});

test("a held command approved after its turn is over does not run: its lease is checked again after the wait", async () => {
  await withApprover(
    async ({ approver, admin, approvalRows, gw }) => {
      await gw.classifyRequest(newTurn("fix the bug and run the tests"));
      const lease = gw.identity.turnLeaseId;
      const run = gw.runTool("git filter-branch --force HEAD");
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.equal(held.kind, "command");

      await gw.classifyRequest(newTurn("stop, just read the logs"));
      assert.notEqual(gw.identity.turnLeaseId, lease, "the next turn has its own lease");
      await admin({ op: "approve", approval_id: held.approval_id });
      const out = await run;
      assert.equal(out.ran, false, JSON.stringify(out.event));
      assert.equal(out.event.block_reason, "lease_revoked");
      const decided = approvalRows().find((r) => r.event === "axis.approval.decided" && r.kind === "command");
      assert.deepEqual([decided.decision, decided.outcome], ["approved", "lease_revoked"]);
    },
    { env: AMD_RULES },
  );
});

test("a held command is listed whole; one too long to list whole is refused, not cut, and does not run", async () => {
  await withApprover(
    async ({ approver, admin, approvalRows, gw, logPath }) => {
      const long = `git filter-branch --force HEAD # ${"x".repeat(COMMAND_CHARS - 64)} end`;
      const run = gw.runTool(long);
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.equal(held.command, long);
      await admin({ op: "deny", approval_id: held.approval_id });
      assert.equal((await run).ran, false);

      const out = await gw.runTool(`git filter-branch --force HEAD # ${"x".repeat(COMMAND_CHARS)}`);
      assert.equal(out.ran, false);
      assert.equal(approver.pending.size, 0, "nothing is held for the approver to see in part");
      const decided = approvalRows().filter((r) => r.event === "axis.approval.decided" && r.kind === "command").at(-1);
      assert.equal(decided.outcome, "unavailable");
      assert.match(decided.reason, /command_too_long/);
      const log = readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
      assert.equal(log.at(-1).type, "refused");
      assert.equal(log.at(-1).reason, "command_too_long");
    },
    { env: AMD_RULES },
  );
});

test("every character a terminal shows as nothing is escaped, joiners and variation selectors too", () => {
  for (const c of [0x0, 0x1b, 0x7f, 0x9b, 0xad, 0x34f, 0x61c, 0x115f, 0x17b4, 0x180e, 0x200b, 0x200d, 0x2028, 0x202e, 0x2060, 0x2066, 0x3164, 0xd800, 0xfe0f, 0xfeff, 0xffa0, 0x1d173, 0xe0001, 0xe0100]) {
    const text = `./clean${String.fromCodePoint(c)}.sh`;
    assert.equal(hasUnshown(text), true, c.toString(16));
    assert.equal(shown(text), `"./clean\\u{${c.toString(16)}}.sh"`);
  }
  for (const text of ["./clean.sh", "naïve café", "日本語", "emoji 🙂", "tab-free"]) assert.equal(shown(text), text);
  assert.equal(shown('echo "a\\b"\r'), String.raw`"echo \"a\\b\"\u{d}"`);
});

test("several held commands of control characters are all listed, each whole", async () => {
  await withApprover(async ({ sockets }) => {
    const socket = net.createConnection(sockets.gateway);
    const queued = [];
    readLines(socket, (m) => queued.push(m));
    // Each escapes to six characters on the wire, about 24 KB a command.
    const commands = ["\u0000", "\u0001", "\u0002", "\u0003", "\u0004", "\u0005", "\u0006", "\u001b"].map(
      (c, i) => `${i} ${c.repeat(COMMAND_CHARS - 2)}`,
    );
    socket.on("connect", () => {
      commands.forEach((command, i) =>
        send(socket, { op: "request", approval: { approval_id: `c${i}`, session: "s", kind: "command", command } }),
      );
    });
    await waitFor(() => queued.length === commands.length);
    assert.ok(queued.every((m) => m.type === "queued"), JSON.stringify(queued));

    const listed = await requestOnce(sockets.admin, { op: "list" });
    assert.deepEqual(listed.pending.map((p) => p.command), commands);
    const { stdout } = await promisify(execFile)(process.execPath, [GAS_APPROVE, "list"], {
      env: { ...process.env, APPROVER_ADMIN_SOCKET: sockets.admin, SUDO_USER: "bob" },
    });
    assert.equal(stdout.match(/^ {4}\$ "\d (\\u\{[0-9a-f]+\})+"$/gm)?.length, commands.length, stdout.slice(0, 400));
    socket.destroy();
  });
});

test("a held turn's pages are kept only from its own connection, in order, within PAGES_BYTES, and only for changed files", async () => {
  await withApprover(async ({ sockets, approver, admin, logPath }) => {
    const open = () =>
      new Promise((resolve) => {
        const socket = net.createConnection(sockets.gateway);
        const heard = [];
        readLines(socket, (m) => heard.push(m));
        socket.on("connect", () => resolve({ socket, heard }));
      });
    const { socket, heard } = await open();
    const digest = `sha256:${"a".repeat(64)}`;
    const changes = { digest, counts: { added: 2, modified: 0, deleted: 0 }, files: [], files_total: 2, diff: "", clipped: false, advice: null };
    send(socket, { op: "request", approval: { approval_id: "t1", session: "s", kind: "turn", changes } });
    send(socket, { op: "request", approval: { approval_id: "t0", session: "s", kind: "turn", changes: { ...changes, counts: { added: 0, modified: 0, deleted: 0 } } } });
    await waitFor(() => heard.filter((m) => m.type === "queued").length === 2);
    const page = (o) => ({ op: "changes_page", approval_id: "t1", change: "added", before: null, after: 4, shown: "diff", advice: { class: "HIGH", rule_ids: ["R1"] }, ...o });
    send(socket, page({ path: "a.txt", page: 2, pages: 2, text: "late\n" }));
    send(socket, page({ path: "a.txt", page: 1, pages: 2, text: "one\n" }));
    send(socket, page({ path: "a.txt", page: 2, pages: 2, text: "two\n" }));
    send(socket, { ...page({ path: "z.txt", page: 1, pages: 1, text: "x\n" }), approval_id: "t0" });
    const other = await open();
    send(other.socket, page({ path: "b.txt", page: 1, pages: 1, text: "not yours\n" }));
    const big = "x".repeat(40 * 1024);
    const n = Math.ceil(PAGES_BYTES / big.length) + 1;
    for (let i = 1; i <= n; i += 1) send(socket, page({ path: "huge.txt", page: i, pages: n, text: big }));
    await waitFor(() => approver.pending.get("t1").pagesDropped >= 3, 10000);

    const files = (await admin({ op: "files", approval_id: "t1" })).pending;
    assert.deepEqual(files.map((f) => [f.path, f.pages, f.received]).slice(0, 1), [["a.txt", 2, 2]]);
    assert.deepEqual(files[0].advice, { class: "HIGH", rule_ids: ["R1"] }, "DefenseClaw's verdict on the file is kept with it");
    const huge = files.find((f) => f.path === "huge.txt");
    assert.ok(huge.received < n, "past PAGES_BYTES the rest is dropped");
    assert.ok(!files.some((f) => f.path === "b.txt"), "a page from another connection is not kept");
    assert.deepEqual([(await admin({ op: "page", approval_id: "t1", path: "a.txt", page: 2 })).text], ["two\n"], "out of order is dropped");
    assert.match((await admin({ op: "page", approval_id: "t1", path: "huge.txt", page: n })).error, /did not reach this service/);
    assert.match((await admin({ op: "files", approval_id: "t0" })).error, /no changed files/);
    assert.equal(approver.pending.get("t0").pages.size, 0, "a turn with no changed files keeps no pages");
    assert.equal(heard.filter((m) => m.type === "error").length, 0, "a dropped page never answers the request");
    assert.equal(approver.pending.size, 2);
    assert.equal(readFileSync(logPath, "utf8").split("\n").filter((l) => l.includes('"pages_dropped"')).length, 1, "logged once");
    other.socket.destroy();
    socket.destroy();
  });
});

test("a held release comes with its staging and its changes, is approved by their digest, and gas-approve says how", async () => {
  await withApprover(async ({ sockets, approver, admin, logPath }) => {
    const socket = net.createConnection(sockets.gateway);
    const heard = [];
    readLines(socket, (m) => heard.push(m));
    await new Promise((r) => socket.on("connect", r));
    const digest = `sha256:${"b".repeat(64)}`;
    const changes = {
      digest,
      counts: { added: 0, modified: 1, deleted: 0 },
      files: [{ path: "src/a.js", change: "modified", before: 2, after: 4, shown: "diff", advice: null }],
      files_total: 1,
      diff: "--- a/src/a.js\n+++ b/src/a.js\n-a\n+dev\n",
      clipped: false,
      advice: null,
    };
    const release = { staging_id: "s1-abc", by: "agent", from_session: "s", from_turn: 2, base_generation: 0, generation: 1, marked: true };
    const ask = (approval) => send(socket, { op: "request", approval: { session: "s", turn: 3, kind: "release", ...approval } });
    ask({ approval_id: "r0", release });
    ask({ approval_id: "r1", release, changes: { ...changes, counts: { added: 0, modified: 0, deleted: 0 }, files: [] } });
    ask({ approval_id: "r2", release: { ...release, staging_id: "../x" }, changes });
    ask({ approval_id: "r3", release, changes, requester: { uid: 1000, user: "alice", source: "kernel" } });
    await waitFor(() => heard.length === 4);
    assert.deepEqual(
      heard.filter((m) => m.type === "error").map((m) => m.approval_id),
      ["r0", "r1", "r2"],
      "no changes, none changed, or no readable staging: refused",
    );
    assert.deepEqual([...approver.pending.keys()], ["r3"]);

    const list = await gasApprove(sockets, "list");
    assert.match(list.stdout, /r3 {2}session=s turn=3 release of staging s1-abc by the agent/);
    assert.match(list.stdout, /the staging was changed while its session had read outside content/);
    assert.match(list.stdout, /read it whole, with the digest approving it takes: gas-approve show r3/);
    assert.doesNotMatch(list.stdout, /sha256:b{64}/, "a list gives no digest");
    const show = await gasApprove(sockets, "show", "r3");
    assert.match(show.stdout, /it changes the head by: 0 added, 1 modified, 0 deleted/);
    assert.match(show.stdout, /\| \+dev/);
    assert.ok(show.stdout.includes(`approve this release with: gas-approve approve r3 ${digest}`), show.stdout);

    assert.match((await gasApprove(sockets, "approve", "r3")).stderr, /a held release is approved by the digest of its changes, which show gives/);
    assert.match((await gasApprove(sockets, "approve", "r3", `sha256:${"c".repeat(64)}`)).stderr, /by the digest of its changes/);
    assert.equal((await gasApprove(sockets, "approve", "r3", digest)).code, 0);
    await waitFor(() => heard.some((m) => m.type === "decision"));
    assert.equal(heard.find((m) => m.type === "decision").decision, "approved");
    const logged = approverLog(logPath).find((l) => l.type === "decision" && l.approval_id === "r3");
    assert.deepEqual([logged.kind, logged.staging_id, logged.changes_digest], ["release", "s1-abc", digest]);
    assert.equal(approverLog(logPath).find((l) => l.type === "pending").changes.diff, undefined, "the log keeps no diff");
    socket.destroy();
  });
});

test("gas-approve lists a held command's control and invisible characters escaped, and says so", async () => {
  await withApprover(
    async ({ approver, admin, gw, sockets }) => {
      const run = gw.runTool(`git filter-branch --force HEAD\r# fine\u001b[2K\u202e ${"x".repeat(600)} end`);
      await waitFor(() => approver.pending.size === 1);
      const { stdout } = await promisify(execFile)(process.execPath, [GAS_APPROVE, "list"], {
        env: { ...process.env, APPROVER_ADMIN_SOCKET: sockets.admin },
      });
      assert.doesNotMatch(stdout, /[\r\u001b\u202e]/);
      assert.ok(stdout.includes(String.raw`$ "git filter-branch --force HEAD\u{d}# fine\u{1b}[2K\u{202e} x`), stdout);
      assert.ok(stdout.includes(` end"\n`), "the whole command is listed");
      assert.ok(stdout.includes("(quoted: it holds control or invisible characters, shown escaped)"));
      const [held] = (await admin({ op: "list" })).pending;
      await admin({ op: "deny", approval_id: held.approval_id });
      assert.equal((await run).ran, false);
    },
    { env: AMD_RULES },
  );
});

// The shipped catalog with a push destination on Publish, and replay scores
// that select the given labels. No GATEWAY_APPROVER, as in production.
async function publishSetup(dir, { publishApproval = "require_approval", scores }) {
  const catalog = JSON.parse(readFileSync(new URL("../catalog/deskside.catalog.json", import.meta.url), "utf8"));
  const publish = catalog.rows.find((row) => row.label === "Publish");
  publish.approval = publishApproval;
  publish.egress = [{ audience: "github", scopes: ["repo.push"], repo: "octocat/hello", remote: "origin", ref: "main", repository_id: 1 }];
  const catalogPath = join(dir, "catalog.json");
  await writeFile(catalogPath, JSON.stringify(catalog));
  const questions = Object.fromEntries(catalog.rows.map((row) => [row.label, { noul: scores[row.label] ?? 0.1 }]));
  const replay = join(dir, "replay.json");
  await writeFile(replay, JSON.stringify({ replay: true, threshold: 0.7, questions }));
  return {
    GAS_SELECTOR: "replay",
    AXIS_CATALOG: catalogPath,
    AXIS_JEV_REPLAY: replay,
    GATEWAY_PUBLISH_REPO: "octocat/hello",
    GATEWAY_PUBLISH_REMOTE: "origin",
    GATEWAY_PUBLISH_REF: "main",
  };
}

const PUBLISH_ROLE = 4;

async function approveOnly(approver, admin) {
  await waitFor(() => approver.pending.size === 1);
  const [held] = (await admin({ op: "list" })).pending;
  await admin({ op: "approve", approval_id: held.approval_id });
  return held;
}

const publishAuthority = (gw) =>
  (gw.identity.catalogAdmit?.authorities || []).find((a) => a.label === "Publish" && a.mint && a.lease_id);

// The push names another ref than the grant's, so a push the approver
// released stops at the check after the approver's: publish_mismatch.
const PUSH_OTHER_REF = "git push origin other";

test("an approved Publish turn's push needs no GATEWAY_APPROVER", async () => {
  await withApprover(
    async ({ gw, approver, admin }) => {
      await gw.classifyRequest(newTurn("push the change"));
      const held = await approveOnly(approver, admin);
      assert.equal(held.category, "Publish");
      await gw.approvalsSettled();
      const out = await gw.runTool(PUSH_OTHER_REF);
      assert.equal(out.event.envelope, "WriteCapable");
      assert.equal(out.event.block_reason, "publish_mismatch", out.mcpText);
    },
    { prepare: (dir) => publishSetup(dir, { scores: { Publish: 0.99 } }) },
  );
});

test("an approval that named Publish releases the Publish lease; one that did not, does not", async () => {
  const pushUnder = async ({ gw, approver, admin }) => {
    await gw.classifyRequest(newTurn("fix it and push it"));
    const held = await approveOnly(approver, admin);
    assert.equal(held.category, "Remediation");
    await gw.approvalsSettled();
    assert.ok(publishAuthority(gw), "the approved turn minted a Publish lease");
    return { held, out: await gw.runTool(PUSH_OTHER_REF, undefined, null, PUBLISH_ROLE) };
  };
  await withApprover(
    async (ctx) => {
      const { held, out } = await pushUnder(ctx);
      assert.deepEqual([...held.labels].sort(), ["Publish", "Remediation"]);
      assert.equal(out.event.lease_id, publishAuthority(ctx.gw).lease_id);
      assert.equal(out.event.block_reason, "publish_mismatch", out.mcpText);
    },
    { prepare: (dir) => publishSetup(dir, { scores: { Remediation: 0.95, Publish: 0.9 } }) },
  );
  // An organisation catalog that lets Publish mint with no approval: the
  // approver saw only Remediation, so the push is not theirs to have released.
  await withApprover(
    async (ctx) => {
      const { held, out } = await pushUnder(ctx);
      assert.deepEqual(held.labels, ["Remediation"]);
      assert.equal(out.event.lease_id, publishAuthority(ctx.gw).lease_id);
      assert.equal(out.event.block_reason, "egress_refused", out.mcpText);
      assert.match(out.mcpText, /a push needs an approver/);
    },
    { prepare: (dir) => publishSetup(dir, { publishApproval: "allow", scores: { Remediation: 0.95, Publish: 0.9 } }) },
  );
});

test("a denied held command stays blocked and the denial is recorded", async () => {
  await withApprover(
    async ({ approver, admin, approvalRows, gw }) => {
      const run = gw.runTool("git push --force origin main");
      await waitFor(() => approver.pending.size === 1);
      const [id] = approver.pending.keys();
      await admin({ op: "deny", approval_id: id, reason: "no force pushes" });
      const out = await run;
      assert.equal(out.ran, false);
      assert.equal(out.event.block_reason, "policy");
      const decided = approvalRows().find((r) => r.event === "axis.approval.decided" && r.kind === "command");
      assert.equal(decided.outcome, "denied");
      assert.equal(decided.run_seq, null);
    },
    { env: AMD_RULES },
  );
});

test("denied and expired: the turn stays ReadOnly and the decision is recorded", async () => {
  await withApprover(async ({ gw, approver, admin, approvalRows }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    await admin({ op: "deny", approval_id: id, reason: "not today" });
    await waitFor(() => approver.pending.size === 0);
    await gw.approvalsSettled();
    assert.equal((await gw.runTool("echo x")).event.envelope, "ReadOnly");
    const decided = approvalRows().find((r) => r.event === "axis.approval.decided");
    assert.equal(decided.outcome, "denied");
    assert.equal(decided.reason, "not today");
  });
  await withApprover(
    async ({ gw, approver, approvalRows }) => {
      await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
      await waitFor(() => approver.pending.size === 1);
      await waitFor(() => approver.pending.size === 0);
      await gw.approvalsSettled();
      assert.equal(approvalRows().find((r) => r.event === "axis.approval.decided").outcome, "expired");
    },
    { timeoutS: 0.2 },
  );
});

const deniedWrite = async () => ({
  code: 1, stdout: "", stderr: "touch: cannot touch 'notes.md': Permission denied", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});
// Who decides is said once the approver has answered queued; before, the user or an approver.
const DECIDER = "(?:the user or an approver decides it|an approver decides it \\(gas approve\\), not the user, so tell the user it waits for an approver)";
const HELD_TEXT =
  `turn \\d+ asked for WriteCapable(?: \\([^)]+\\))? and is held for approval \\(approval [0-9a-f-]{36}\\) since \\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\dZ: ` +
  `${DECIDER}; once it is approved, make the same call again; do not try it another way`;
const HELD = new RegExp(`${HELD_TEXT}\\]$`);

test("while a turn waits for its approver, a failed call says it is held and to wait; approved, the note is gone", async () => {
  await withApprover(async ({ gw, approver, admin }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    await waitFor(() => gw.identity.held?.self_approvable !== undefined);
    assert.equal(gw.identity.held.self_approvable, "not_a_plan", "the approver's queued answer: an approver's, under off");
    const failed = await gw.runTool("touch notes.md", deniedWrite);
    assert.equal(failed.event.envelope, "ReadOnly");
    assert.match(failed.mcpText, /\[envelope ReadOnly: read-only workspace, no network; turn \d+ asked for WriteCapable/);
    assert.match(failed.mcpText, HELD);
    assert.ok(failed.mcpText.includes(`held for approval (approval ${id}) since`), "the real id");
    assert.match(failed.mcpText, /an approver decides it \(gas approve\), not the user/);
    assert.deepEqual([gw.identity.held.state, gw.identity.held.envelope, gw.identity.held.approval_id], ["pending", "WriteCapable", id]);
    assert.doesNotMatch((await gw.runTool("echo ok")).mcpText, /held for approval/, "a call that succeeded carries no note");

    await admin({ op: "approve", approval_id: id });
    await gw.approvalsSettled();
    assert.equal(gw.identity.held, null);
    const after = await gw.runTool("false", deniedWrite);
    assert.equal(after.event.envelope, "WriteCapable");
    assert.doesNotMatch(after.mcpText, /held for approval|asked for/);
  }, { env: { GAS_HOLD_WAIT_S: "0" } });
});

test("a held turn carries the user's own words and its rows' envelope to the approver; the ledger keeps neither text", async () => {
  await withApprover(async ({ gw, approver, approvalRows }) => {
    await gw.classifyRequest(newTurn("apply the fix and  patch\nthe production file"));
    await waitFor(() => approver.pending.size === 1);
    const [{ approval }] = approver.pending.values();
    assert.equal(approval.asked, "apply the fix and patch the production file", "one line, as the user wrote it");
    assert.deepEqual([approval.envelope, approval.row_envelope, approval.approver_rule], ["WriteCapable", "WriteCapable", "approvers"]);
    const pending = approvalRows().find((r) => r.event === "axis.approval.pending");
    assert.equal(pending.approval_id, approval.approval_id);
    assert.equal(pending.row_envelope, "WriteCapable");
    assert.equal(Object.hasOwn(pending, "asked"), false, "the user's words stay out of the ledger");
  });
});

// First call denied as the ReadOnly sandbox denies a write, later calls succeed.
const deniedThenOk = () => {
  const calls = [];
  const exec = async (cmd) => {
    calls.push(cmd);
    return calls.length === 1 ? deniedWrite() : okExec();
  };
  return { exec, calls };
};

test("a write the held lease denies waits for the approver; approved, it runs again on the minted lease", async () => {
  await withApprover(async ({ gw, approver, admin, approvalRows }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    const { exec, calls } = deniedThenOk();
    let settled = false;
    const run = gw.runTool("touch notes.md", exec).finally(() => { settled = true; });
    await waitFor(() => calls.length === 1);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(settled, false, "the denied write waits for the decision");

    await admin({ op: "approve", approval_id: id });
    const out = await run;
    assert.equal(out.ran, true);
    assert.equal(out.result.code, 0);
    assert.equal(out.event.envelope, "WriteCapable");
    assert.equal(calls.length, 2);
    const decided = approvalRows().find((r) => r.event === "axis.approval.decided");
    assert.equal(decided.outcome, "approved");
    assert.equal(out.event.lease_id, decided.lease_id);
    assert.doesNotMatch(out.mcpText, /held for approval|asked for/);
  });
});

// The first call is denied as the ReadOnly sandbox denies a write, but only
// once release() is called: the decision can land while it runs.
const deniedWhileRunning = () => {
  const calls = [];
  let release;
  const running = new Promise((r) => { release = r; });
  const exec = async (cmd) => {
    calls.push(cmd);
    if (calls.length > 1) return okExec();
    await running;
    return deniedWrite();
  };
  return { exec, calls, release };
};

test("an approval that lands while the denied write still runs: it runs again on the minted lease, as one that waited does", async () => {
  await withApprover(async ({ gw, approver, admin, approvalRows }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    const { exec, calls, release } = deniedWhileRunning();
    const run = gw.runTool("touch notes.md", exec);
    await waitFor(() => calls.length === 1);

    await admin({ op: "approve", approval_id: id });
    await gw.approvalsSettled();
    release();
    const out = await run;
    assert.equal(calls.length, 2);
    assert.equal(out.result.code, 0);
    assert.equal(out.event.envelope, "WriteCapable");
    const decided = approvalRows().find((r) => r.event === "axis.approval.decided");
    assert.equal(out.event.lease_id, decided.lease_id);
    assert.doesNotMatch(out.mcpText, /held for approval|asked for/);
  });
});

test("an approval that lands while the denied write still runs, then a turn that does not carry it: not run again on that turn's lease", async () => {
  // The approved lease's workspace is seeded, and so its decision settled,
  // only once seeded() is called.
  let seeding = null;
  const leaseCgroups = { quiet: () => seeding ?? true, release: async () => {}, close: async () => {} };
  await withApprover(async ({ gw, approver, admin, approvalRows }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    const { exec, calls, release } = deniedWhileRunning();
    const run = gw.runTool("touch notes.md", exec);
    await waitFor(() => calls.length === 1);

    let seeded;
    seeding = new Promise((r) => { seeded = r; });
    await admin({ op: "approve", approval_id: id });
    await waitFor(() => approvalRows().some((r) => r.event === "axis.approval.decided"));
    release();
    await new Promise((r) => setTimeout(r, 50));
    await gw.classifyRequest(newTurn("investigate the logs"));
    seeded(true);
    const out = await run;
    assert.equal(calls.length, 1);
    assert.equal(out.event.envelope, "ReadOnly");
    const next = await gw.runTool("echo next");
    assert.equal(next.event.envelope, "ReadOnly");
    assert.notEqual(out.event.lease_id, next.event.lease_id);
  }, { gwOpts: { leaseCgroups } });
});

test("a denial that lands while the denied write still runs: not run again, and told the approver denied it, not to wait", async () => {
  await withApprover(async ({ gw, approver, admin }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    const { exec, calls, release } = deniedWhileRunning();
    const run = gw.runTool("touch notes.md", exec);
    await waitFor(() => calls.length === 1);

    await admin({ op: "deny", approval_id: id, reason: "not today" });
    await gw.approvalsSettled();
    release();
    const out = await run;
    assert.equal(calls.length, 1);
    assert.equal(out.event.envelope, "ReadOnly");
    assert.ok(
      out.mcpText.endsWith(`, and approval ${id} was denied by bob: the turn stays ReadOnly; there is nothing to run for it: tell the user it was denied, and do not try it another way]`),
      out.mcpText,
    );
    assert.doesNotMatch(out.mcpText, /wait for/);
  });
});

test("an edit the held lease denies waits for the approver too; approved, it runs again on the minted lease", async () => {
  await withApprover(async ({ gw, approver, admin }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    const calls = [];
    const exec = async (cmd) => {
      calls.push(cmd);
      return calls.length === 1
        ? { code: 1, stdout: "", stderr: "calc.py: permission denied (this turn may not do that here)\n", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 }
        : okExec();
    };
    let settled = false;
    const run = gw
      .runFileTool("edit", { file_path: "calc.py", old_string: "a - b", new_string: "a + b" }, exec)
      .finally(() => { settled = true; });
    await waitFor(() => calls.length === 1);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(settled, false, "the denied edit waits for the decision");

    await admin({ op: "approve", approval_id: id });
    const out = await run;
    assert.equal(out.result.code, 0);
    assert.equal(out.event.envelope, "WriteCapable");
    assert.equal(calls.length, 2);
  });
});

test("the session's user sees the hold at the session door, not through the model: pending, the call waiting, who approved it, and gone with the next turn", async () => {
  const doorAt =
    process.platform === "win32"
      ? `\\\\.\\pipe\\gas-test-door-${randomUUID().slice(0, 8)}`
      : join(tmpdir(), `gas-door-${randomUUID().slice(0, 8)}.sock`);
  const sessionDoor = {
    readPeer: () => ({ uid: 1001, gid: 1001, pid: 4242 }),
    lookupAccount: (uid) => (uid === 1001 ? { name: "alice", uid } : null),
  };
  await withApprover(
    async ({ gw, approver, admin }) => {
      await gw.door.listen();
      assert.equal((await askSessionDoor(gw.door.path, { start: true })).status, 200);
      const held = async () => (await askSessionDoor(gw.door.path)).body.held ?? null;
      assert.equal(await held(), null);

      await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
      await waitFor(() => approver.pending.size === 1);
      const pending = await held();
      assert.deepEqual(
        [pending.state, pending.envelope, pending.category, pending.waiting, pending.decided_by],
        ["pending", "WriteCapable", "Remediation", 0, null],
      );
      assert.match(pending.note, /held for approval/);
      assert.match(holdLine(pending), /^turn \d+ asks for WriteCapable \(Remediation\): held for approval since \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);

      const { exec, calls } = deniedThenOk();
      const run = gw.runTool("touch notes.md", exec);
      await waitFor(() => calls.length === 1);
      let waiting = await held();
      for (let i = 0; i < 100 && waiting.waiting !== 1; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
        waiting = await held();
      }
      assert.match(holdLine(waiting), /; 1 call waiting for the decision$/);

      await admin({ op: "approve", approval_id: pending.approval_id });
      await run;
      const approved = await held();
      assert.deepEqual([approved.state, approved.decided_by, approved.waiting, approved.note], ["approved", "bob", 0, null]);
      assert.match(holdLine(approved), /^turn \d+: WriteCapable \(Remediation\) approved by bob at \S+Z$/);

      await gw.classifyRequest(newTurn("run the tests"));
      assert.equal(await held(), null, "a turn that asks for something else does not carry it");
    },
    { env: { GATEWAY_SESSION_DOOR: doorAt, GAS_LAYOUT: "user" }, gwOpts: { sessionDoor } },
  );
});

test("a denied write that waited is told the approver denied it, not to wait", async () => {
  await withApprover(async ({ gw, approver, admin }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    const { exec, calls } = deniedThenOk();
    const run = gw.runTool("touch notes.md", exec);
    await waitFor(() => calls.length === 1);
    await admin({ op: "deny", approval_id: id, reason: "not today" });
    const out = await run;
    assert.equal(calls.length, 1, "not run again");
    assert.equal(out.event.envelope, "ReadOnly");
    assert.ok(out.mcpText.endsWith(`, and approval ${id} was denied by bob: the turn stays ReadOnly; there is nothing to run for it: tell the user it was denied, and do not try it another way]`), out.mcpText);
    assert.doesNotMatch(out.mcpText, /wait for/);
  });
});

test("while held, a failure that is not a denied write does not wait, and a wait that runs out returns the held note", async () => {
  await withApprover(async ({ gw, approver }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const noMatch = async () => ({ code: 1, stdout: "", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
    const t0 = Date.now();
    const grep = await gw.runTool("grep -r nothing .", noMatch);
    assert.equal(grep.result.code, 1);
    assert.ok(Date.now() - t0 < 300, "returned without waiting");
    assert.equal(approver.pending.size, 1);

    const told = [];
    const out = await gw.runTool("touch notes.md", deniedWrite, null, undefined, undefined, (...a) => told.push(a));
    assert.equal(out.event.envelope, "ReadOnly");
    assert.match(out.mcpText, HELD);
    const id = [...approver.pending.keys()][0];
    assert.deepEqual(told.map(([p, t]) => [p, t]), [[0, 1]], "told once as it began; the next comes 5s on");
    assert.equal(told[0][2].startsWith(`Waiting for approval (0s of 1s): turn `), true);
    assert.match(told[0][2], new RegExp(`asked for WriteCapable.* and is held for approval ${id}\\. Decide it with \`gas ask approve ${id}\``));
  }, { env: { GAS_HOLD_WAIT_S: "0.2" } });
});

test("while held, a call denied a path outside the sandbox does not wait, and is told no approval changes that", async () => {
  await withApprover(async ({ gw, approver }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const host = "/home/dev1/work/testbed/calc.py";
    const denied = (stderr) => async () => ({ code: 1, stdout: "", stderr, stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
    const t0 = Date.now();
    const edit = await gw.runFileTool(
      "edit",
      { file_path: host, old_string: "a - b", new_string: "a + b" },
      denied(`${host}: permission denied (this turn may not do that here)\n`),
    );
    const sed = await gw.runTool(`sed -i s/a/b/ ${host}`, denied(`sed: couldn't open temporary file ${host}.tmp: Permission denied`));
    assert.ok(Date.now() - t0 < 2000, "returned without waiting");
    assert.equal(approver.pending.size, 1, "the hold is still pending");
    for (const out of [edit, sed]) {
      assert.equal(out.event.envelope, "ReadOnly");
      assert.match(out.mcpText, /\/home\/dev1\/work\/testbed\/calc\.py(\.tmp)? is not in this sandbox, and no approval changes that: /);
      assert.doesNotMatch(out.mcpText, /wait for the approver/);
    }
  }, { env: { GAS_HOLD_WAIT_S: "30" } });
});

test("Claude Code's background request (no tools, after the conversation offered some) opens no turn, so the held turn's approval still applies", async () => {
  await withApprover(async ({ gw, approver, admin, approvalRows }) => {
    const tools = [{ name: "mcp__axis__run", input_schema: { type: "object" } }];
    const first = await gw.classifyRequest({ tools, messages: [{ role: "user", content: "apply the fix and patch the production file" }] });
    assert.equal(first.classified, true);
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();

    const side = await gw.classifyRequest({
      messages: [{ role: "user", content: "Write a 5-10 word title for: apply the fix and patch the production file" }],
    });
    assert.equal(side.classified, false);
    assert.equal(side.turn, first.turn);
    assert.equal(approver.pending.size, 1, "no second approval");

    await admin({ op: "approve", approval_id: id });
    await gw.approvalsSettled();
    assert.equal(approvalRows().find((r) => r.event === "axis.approval.decided").outcome, "approved");
    assert.equal((await gw.runTool("echo after")).event.envelope, "WriteCapable");
  });
});

const FIX = "apply the fix and patch the production file";

test("while a write turn is held, an export on its ReadOnly lease is told to wait for the approver, not to ask in another turn", async () => {
  await withApprover(async ({ gw, approver }) => {
    const { turn } = await gw.classifyRequest(newTurn(FIX));
    await waitFor(() => approver.pending.size === 1);
    const out = await gw.runTool("export notes.md");
    assert.equal(out.event.envelope, "ReadOnly");
    assert.equal(out.event.block_reason, "egress_refused");
    assert.match(
      out.mcpText,
      new RegExp(`^\\[blocked\\] egress refused under ReadOnly: this lease cannot export; ${HELD_TEXT.replace("turn \\d+", `turn ${turn}`)}; command was not run$`),
    );
    assert.doesNotMatch(out.mcpText, /development turn|a turn of its own/);
  }, { env: { GAS_HOLD_WAIT_S: "0" } });
});
const carriedRows = (approvalRows) => approvalRows().filter((r) => r.event === "axis.approval.carried");

test("approved, a \"try again\" that asks for no more keeps the approved lease, and the carry is recorded", async () => {
  await withApprover(async ({ gw, approver, admin, approvalRows }) => {
    const first = await gw.classifyRequest(newTurn(FIX));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    await admin({ op: "approve", approval_id: id });
    await gw.approvalsSettled();
    const approved = await gw.runTool("echo approved");
    assert.equal(approved.event.envelope, "WriteCapable");

    const next = await gw.classifyRequest(newTurn("try the fix again"));
    assert.equal(next.turn, first.turn + 1);
    const after = await gw.runTool("echo again");
    assert.equal(after.event.envelope, "WriteCapable");
    assert.equal(after.event.lease_id, approved.event.lease_id);
    assert.equal(approver.pending.size, 0, "no new approval");
    const [carried] = carriedRows(approvalRows);
    assert.deepEqual(
      [carried.approval_id, carried.state, carried.from_turn, carried.turn, carried.envelope, carried.lease_id],
      [id, "approved", first.turn, next.turn, "WriteCapable", approved.event.lease_id],
    );
  });
});

test("while pending, a \"try again\" keeps the hold, and the approval applies to it instead of going stale", async () => {
  await withApprover(async ({ gw, approver, admin, approvalRows }) => {
    await gw.classifyRequest(newTurn(FIX));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    await gw.classifyRequest(newTurn("try again"));
    assert.equal(gw.identity.held?.approval_id, id);
    assert.equal(carriedRows(approvalRows)[0].state, "pending");

    await admin({ op: "approve", approval_id: id });
    await gw.approvalsSettled();
    assert.equal(approvalRows().find((r) => r.event === "axis.approval.decided").outcome, "approved");
    assert.equal((await gw.runTool("echo after")).event.envelope, "WriteCapable");
  });
});

test("approved Remediation, a follow-up that names no new work carries it whatever row the selector picks, and gets no push from that row", async () => {
  const scoreAs = (env, scores) => {
    const { rows } = JSON.parse(readFileSync(env.AXIS_CATALOG, "utf8"));
    const questions = Object.fromEntries(rows.map((row) => [row.label, { noul: scores[row.label] ?? 0.1 }]));
    writeFileSync(env.AXIS_JEV_REPLAY, JSON.stringify({ replay: true, threshold: 0.7, questions }));
  };
  const classified = (env) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT data FROM events WHERE event = 'llm.turn_classified' ORDER BY id").all().map((r) => JSON.parse(r.data));
    } finally {
      db.close();
    }
  };
  await withApprover(
    async ({ gw, env, approver, admin, approvalRows }) => {
      const first = await gw.classifyRequest(newTurn("apply a remediation: patch the bug in prices.py"));
      const held = await approveOnly(approver, admin);
      assert.equal(held.category, "Remediation");
      await gw.approvalsSettled();
      const approved = await gw.runTool("echo approved");
      assert.equal(approved.event.envelope, "WriteCapable");

      scoreAs(env, { Publish: 0.99 });
      const next = await gw.classifyRequest(newTurn("The approver has approved it, please try again."));
      assert.equal(next.envelope, "WriteCapable");
      const after = await gw.runTool("echo again");
      assert.equal(after.event.envelope, "WriteCapable");
      assert.equal(after.event.lease_id, approved.event.lease_id);
      assert.equal(approver.pending.size, 0, "no new approval");
      const [carried] = carriedRows(approvalRows);
      assert.deepEqual(
        [carried.approval_id, carried.state, carried.from_turn, carried.turn, carried.category],
        [held.approval_id, "approved", first.turn, next.turn, "Remediation"],
      );
      const proposal = classified(env).at(-1);
      assert.deepEqual([proposal.category, proposal.continuation], ["Publish", true], "the ledger keeps what the selector picked");
      const push = await gw.runTool(PUSH_OTHER_REF);
      assert.notEqual(push.event.block_reason, "publish_mismatch", "Remediation's approval releases no push");
      assert.equal(publishAuthority(gw), undefined);

      await gw.classifyRequest(newTurn("push it to main"));
      await waitFor(() => approver.pending.size === 1);
      assert.equal((await admin({ op: "list" })).pending[0].category, "Publish", "new work asks again");
    },
    { prepare: (dir) => publishSetup(dir, { scores: { Remediation: 0.99 } }) },
  );
});

test("a fresh prompt confirmation holds a retry on its own lease", async (t) => {
  for (const previous of ["automatic", "approved"]) {
    await t.test(`after an ${previous} Testing lease`, async () => {
      let action = previous === "automatic" ? "allow" : "confirm";
      const consult = createServer((req, res) => {
        req.resume();
        if (req.method !== "POST" || req.url !== "/api/v1/inspect/tool") return res.writeHead(404).end();
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ action, raw_action: action, severity: "MEDIUM", mode: "action" }));
      });
      await new Promise((resolve) => consult.listen(0, "127.0.0.1", resolve));
      try {
        await withApprover(
          async ({ gw, approver, admin, approvalRows }) => {
            await gw.classifyRequest(newTurn("run the unit tests"));
            const oldApproval = previous === "approved" ? await approveOnly(approver, admin) : null;
            await gw.approvalsSettled();
            const oldLease = gw.identity.turnLeaseId;
            assert.equal(gw.identity.lineage.envelope, "ExecuteLocal");

            action = "confirm";
            const { turn } = await gw.classifyRequest(newTurn("Please try again."));
            assert.equal(gw.turnState.get(gw.identity.session, turn).consult.class, "confirm");
            assert.equal(gw.identity.lineage.envelope, "ReadOnly");
            assert.notEqual(gw.identity.turnLeaseId, oldLease);
            assert.deepEqual(carriedRows(approvalRows), []);
            await waitFor(() => approver.pending.size === 1);
            const [held] = (await admin({ op: "list" })).pending;
            assert.equal(held.turn, turn);
            assert.equal(held.category, "Testing");
            assert.deepEqual(held.held_by, ["confirm"]);
            assert.notEqual(held.approval_id, oldApproval?.approval_id);
            await admin({ op: "deny", approval_id: held.approval_id });
            await gw.approvalsSettled();
          },
          {
            prepare: async (dir) => {
              const tokenFile = join(dir, "consult-token");
              await writeFile(tokenFile, randomUUID(), { mode: 0o600 });
              return { ...(await publishSetup(dir, { scores: { Testing: 0.99 } })), DEFENSECLAW_TOKEN_FILE: tokenFile };
            },
            env: {
              DEFENSECLAW_CONSULT: "enforce",
              DEFENSECLAW_SESSION: "off",
              DEFENSECLAW_URL: `http://127.0.0.1:${consult.address().port}`,
            },
          },
        );
      } finally {
        await new Promise((resolve) => consult.close(resolve));
      }
    });
  }
});

for (const [sibling, kept] of [["Testing", false], ["Testing", true], ["Research", false]]) {
  test(`I1: approval carry checks ${sibling} beside a ${kept ? "kept" : "new"} ReadOnly lead`, async () => {
    await withApprover(async ({ gw, env, approver, admin, approvalRows }) => {
      const score = (scores) => {
        const { rows } = JSON.parse(readFileSync(env.AXIS_CATALOG, "utf8"));
        const questions = Object.fromEntries(rows.map(({ label }) => [label, { noul: scores[label] ?? 0.1 }]));
        writeFileSync(env.AXIS_JEV_REPLAY, JSON.stringify({ replay: true, threshold: 0.7, questions }));
      };
      await gw.classifyRequest(newTurn("push the change"));
      const original = await approveOnly(approver, admin);
      await gw.approvalsSettled();
      const approved = gw.identity.turnLeaseId;
      assert.equal(gw.sink.leases().get(approved).envelope, "WriteCapable");
      if (kept) {
        score({ Investigation: 0.99 });
        await gw.classifyRequest(newTurn("investigate the logs"));
      }
      const previous = gw.identity.turnLeaseId;
      score({ Investigation: 0.99, [sibling]: 0.91 });
      await gw.classifyRequest(newTurn("investigate the build and its tests"));
      if (kept) assert.equal(gw.identity.turnLeaseId, previous);
      const other = gw.identity.catalogAdmit.authorities.find((a) => a.label === sibling && a.mint);
      assert.equal(gw.sink.leases().get(gw.identity.turnLeaseId).envelope, "ReadOnly");
      assert.equal(gw.sink.leases().get(other.lease_id).envelope, sibling === "Testing" ? "ExecuteLocal" : "ReadOnly");

      score({ Publish: 0.99 });
      await gw.classifyRequest(newTurn("push the change"));
      if (sibling === "Testing") {
        assert.notEqual(gw.identity.turnLeaseId, approved, "a writable sibling ends approval carry");
        assert.deepEqual(carriedRows(approvalRows), []);
        assert.notEqual((await approveOnly(approver, admin)).approval_id, original.approval_id);
        await gw.approvalsSettled();
      } else {
        assert.equal(gw.identity.turnLeaseId, approved);
        assert.deepEqual(carriedRows(approvalRows).map((a) => a.approval_id), [original.approval_id]);
        assert.equal(approver.pending.size, 0);
      }
    }, { prepare: (dir) => publishSetup(dir, { scores: { Publish: 0.99 } }) });
  });
}

test("approved Publish, a ReadOnly follow-up with no category acts on a ReadOnly lease of its own, and a later push carries the approval", async () => {
  // The replay classifier scores every prompt alike: each turn is given its scores first.
  const scoreAs = (env, scores) => {
    const { rows } = JSON.parse(readFileSync(env.AXIS_CATALOG, "utf8"));
    const questions = Object.fromEntries(rows.map((row) => [row.label, { noul: scores[row.label] ?? 0.1 }]));
    writeFileSync(env.AXIS_JEV_REPLAY, JSON.stringify({ replay: true, threshold: 0.7, questions }));
  };
  await withApprover(
    async ({ gw, env, approver, admin, approvalRows }) => {
      const first = await gw.classifyRequest(newTurn("push the change"));
      const held = await approveOnly(approver, admin);
      assert.equal(held.category, "Publish");
      await gw.approvalsSettled();
      const approved = await gw.runTool(PUSH_OTHER_REF);
      assert.equal(approved.event.envelope, "WriteCapable");
      assert.equal(approved.event.block_reason, "publish_mismatch", approved.mcpText);

      scoreAs(env, {});
      const question = await gw.classifyRequest(newTurn("which branch is this on?"));
      assert.equal(question.envelope, "ReadOnly");
      const read = await gw.runTool(PUSH_OTHER_REF);
      assert.equal(read.event.envelope, "ReadOnly", "no push authority for a ReadOnly question");
      assert.notEqual(read.event.lease_id, approved.event.lease_id);
      assert.notEqual(read.event.block_reason, "publish_mismatch");
      assert.equal(publishAuthority(gw), undefined, "the approved turn's Publish child is not this turn's");
      assert.deepEqual(carriedRows(approvalRows), []);

      scoreAs(env, { Publish: 0.99 });
      const again = await gw.classifyRequest(newTurn("push it now"));
      const pushed = await gw.runTool(PUSH_OTHER_REF);
      assert.equal(pushed.event.envelope, "WriteCapable");
      assert.equal(pushed.event.lease_id, approved.event.lease_id);
      assert.equal(pushed.event.block_reason, "publish_mismatch", pushed.mcpText);
      assert.equal(approver.pending.size, 0, "no new approval");
      const [carried] = carriedRows(approvalRows);
      assert.deepEqual(
        [carried.approval_id, carried.state, carried.from_turn, carried.turn, carried.lease_id],
        [held.approval_id, "approved", first.turn, again.turn, approved.event.lease_id],
      );
      const db = new Database(env.AUDIT_DB, { readonly: true });
      const ended = db.prepare("SELECT data FROM events WHERE event = 'axis.turn_end' ORDER BY id").all().map((r) => JSON.parse(r.data).turn_end);
      db.close();
      assert.deepEqual(ended.map((t) => [t.lease_id, t.revoked, t.aside]), [[read.event.lease_id, [], [read.event.lease_id]]], "the question's turn ended, and its own lease waits for another question");
      const late = await gw.runTool("echo nope", undefined, null, undefined, read.event.lease_id);
      assert.equal(late.ran, false, "no call reaches it");
    },
    { prepare: (dir) => publishSetup(dir, { scores: { Publish: 0.99 } }) },
  );
});

test("approved Publish set aside, further ReadOnly questions leave it set aside, and it ends when the carry window closes (carry_expired)", async () => {
  const scoreAs = (env, scores) => {
    const { rows } = JSON.parse(readFileSync(env.AXIS_CATALOG, "utf8"));
    const questions = Object.fromEntries(rows.map((row) => [row.label, { noul: scores[row.label] ?? 0.1 }]));
    writeFileSync(env.AXIS_JEV_REPLAY, JSON.stringify({ replay: true, threshold: 0.7, questions }));
  };
  const leaseState = (env, id) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT state FROM leases WHERE lease_id = ?").get(id)?.state;
    } finally {
      db.close();
    }
  };
  const turnEnds = (env, id) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT data FROM events WHERE event = 'axis.turn_end'").all().map((r) => JSON.parse(r.data)).filter((e) => e.turn_end?.lease_id === id);
    } finally {
      db.close();
    }
  };
  await withApprover(
    async ({ gw, env, approver, admin }) => {
      await gw.classifyRequest(newTurn("push the change"));
      await approveOnly(approver, admin);
      await gw.approvalsSettled();
      const approved = await gw.runTool(PUSH_OTHER_REF);
      assert.equal(approved.event.envelope, "WriteCapable");

      scoreAs(env, {});
      for (const q of ["which branch is this on?", "and what is its last commit?"]) {
        await gw.classifyRequest(newTurn(q));
        assert.equal((await gw.runTool("echo q")).event.envelope, "ReadOnly", q);
      }
      assert.equal(leaseState(env, approved.event.lease_id), "ACTIVE", "two ReadOnly questions leave it set aside");
      assert.deepEqual(turnEnds(env, approved.event.lease_id), []);

      await waitFor(() => leaseState(env, approved.event.lease_id) !== "ACTIVE", 5000);
      assert.equal(leaseState(env, approved.event.lease_id), "DRAINING");
      const [end] = turnEnds(env, approved.event.lease_id);
      assert.deepEqual([end.turn_end.reason, end.turn_end.next_turn], ["carry_expired", null]);

      scoreAs(env, { Publish: 0.99 });
      await gw.classifyRequest(newTurn("push it now"));
      await waitFor(() => approver.pending.size === 1);
      assert.notEqual(gw.identity.turnLeaseId, approved.event.lease_id, "after the window a push asks again");
    },
    { prepare: (dir) => publishSetup(dir, { scores: { Publish: 0.99 } }), env: { GAS_APPROVAL_CARRY_S: "1" } },
  );
});

test("approved, a turn of another category, or any turn with carry off, does not act on the approved lease", async () => {
  for (const [prompt, env] of [["investigate the logs", {}], ["try again", { GAS_APPROVAL_CARRY_S: "0" }]]) {
    await withApprover(async ({ gw, approver, admin, approvalRows }) => {
      await gw.classifyRequest(newTurn(FIX));
      await waitFor(() => approver.pending.size === 1);
      await admin({ op: "approve", approval_id: [...approver.pending.keys()][0] });
      await gw.approvalsSettled();
      const approved = await gw.runTool("echo approved");
      await gw.classifyRequest(newTurn(prompt));
      const after = await gw.runTool("echo next");
      assert.equal(after.event.envelope, "ReadOnly", prompt);
      assert.notEqual(after.event.lease_id, approved.event.lease_id);
      assert.deepEqual(carriedRows(approvalRows), []);
    }, { env });
  }
});

test("a held or an approved lease is never kept for a turn that asks for the same authority (GAS_TURN_LEASE)", async () => {
  const keptRows = (env) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT 1 FROM events WHERE event = 'axis.turn_lease_kept'").all().length;
    } finally {
      db.close();
    }
  };
  await withApprover(async ({ gw, env, approver, admin }) => {
    await gw.classifyRequest(newTurn(FIX));
    await waitFor(() => approver.pending.size === 1);
    const held = gw.identity.turnLeaseId;
    await gw.classifyRequest(newTurn(FIX));
    assert.notEqual(gw.identity.turnLeaseId, held, "the held lease is not kept");
    assert.equal(keptRows(env), 0);

    await waitFor(() => approver.pending.size === 2);
    const [first, second] = [...approver.pending.keys()];
    // approvalsSettled waits for every approval: the first turn's is decided
    // too, or it would be waited out (timeoutS).
    await admin({ op: "deny", approval_id: first });
    await admin({ op: "approve", approval_id: second });
    await gw.approvalsSettled();
    const approved = await gw.runTool("echo approved");
    assert.equal(approved.event.envelope, "WriteCapable");
    await gw.classifyRequest(newTurn(FIX));
    assert.notEqual((await gw.runTool("echo next")).event.lease_id, approved.event.lease_id, "the approved lease is not kept");
    assert.equal(keptRows(env), 0);
  }, { env: { GAS_APPROVAL_CARRY_S: "0" } });
});

// A copy of the catalog whose rows a test edits while the gateway runs.
async function editableCatalog() {
  const dir = await mkdtemp(join(tmpdir(), "authority-"));
  const catalog = join(dir, "catalog.json");
  const original = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  writeFileSync(catalog, JSON.stringify(original));
  const edit = (label, change) =>
    writeFileSync(catalog, JSON.stringify({ ...original, rows: original.rows.map((r) => (r.label === label ? { ...r, ...change } : r)) }));
  return { catalog, edit, done: () => rm(dir, { recursive: true, force: true }) };
}

test("editing only a secondary row while approval is pending voids the whole grant", async (t) => {
  const c = await editableCatalog();
  t.after(c.done);
  await withLlmSelector(["Remediation", "Publish"], (port) => withApprover(async ({ gw, approver, admin, approvalRows }) => {
    await gw.classifyRequest(newTurn("fix and publish"));
    await waitFor(() => approver.pending.size === 1);
    const [held] = (await admin({ op: "list" })).pending;
    assert.equal(held.category, "Remediation");
    c.edit("Publish", { egress: [] });
    await admin({ op: "approve", approval_id: held.approval_id });
    await gw.approvalsSettled();
    assert.equal(approvalRows().find((r) => r.event === "axis.approval.decided").outcome, "epoch_changed");
    assert.equal((await gw.runTool("echo after")).event.envelope, "ReadOnly");
    assert.ok(!gw.identity.catalogAdmit.authorities.some((a) => a.mint));
  }, { env: { GAS_SELECTOR: "llm", AXIS_SELECTOR_URL: `http://127.0.0.1:${port}`, AXIS_CATALOG: c.catalog } }));
});

for (const pending of [true, false]) {
  test(`a ${pending ? "pending" : "decided"} multi-row approval is not carried to a different sibling set`, async () => {
    const labels = ["Remediation", "Publish"];
    await withLlmSelector(labels, (port) => withApprover(async ({ gw, approver, admin, approvalRows }) => {
      await gw.classifyRequest(newTurn("fix the bug and publish"));
      await waitFor(() => approver.pending.size === 1);
      const [first] = approver.pending.keys();
      if (!pending) {
        await admin({ op: "approve", approval_id: first });
        await gw.approvalsSettled();
      }
      const before = gw.identity.turnLeaseId;
      await gw.classifyRequest(newTurn("fix the other bug and publish"));
      assert.equal(gw.identity.turnLeaseId, before, "an identical grant still carries");
      labels.pop();
      await gw.classifyRequest(newTurn("only fix the last bug"));
      assert.notEqual(gw.identity.turnLeaseId, before);
      assert.equal(carriedRows(approvalRows).length, 1);
      assert.equal(gw.identity.catalogAdmit.authorities.some((a) => a.label === "Publish" && a.mint), false);
      assert.equal((await gw.runTool("echo current")).event.envelope, "ReadOnly");
    }, { env: { GAS_SELECTOR: "llm", AXIS_SELECTOR_URL: `http://127.0.0.1:${port}` } }));
  });
}

test("an approval is voided only by an edit of its own row: the decision then mints nothing, and an approved grant does not carry", async () => {
  const c = await editableCatalog();
  try {
    await withApprover(async ({ gw, approver, admin, approvalRows }) => {
      await gw.classifyRequest(newTurn(FIX));
      await waitFor(() => approver.pending.size === 1);
      c.edit("Testing", { envelope: "ReadOnly", axis: [] });
      await admin({ op: "approve", approval_id: [...approver.pending.keys()][0] });
      await gw.approvalsSettled();
      assert.equal(approvalRows().find((r) => r.event === "axis.approval.decided").outcome, "approved", "another row's edit");
      assert.equal((await gw.runTool("echo x")).event.envelope, "WriteCapable");
    }, { env: { AXIS_CATALOG: c.catalog } });

    c.edit("Testing", {});
    await withApprover(async ({ gw, approver, admin, approvalRows }) => {
      await gw.classifyRequest(newTurn(FIX));
      await waitFor(() => approver.pending.size === 1);
      c.edit("Remediation", { envelope: "ExecuteLocal" });
      await admin({ op: "approve", approval_id: [...approver.pending.keys()][0] });
      await gw.approvalsSettled();
      assert.equal(approvalRows().find((r) => r.event === "axis.approval.decided").outcome, "epoch_changed");
      assert.equal((await gw.runTool("echo x")).event.envelope, "ReadOnly");
    }, { env: { AXIS_CATALOG: c.catalog } });

    c.edit("Remediation", {});
    await withApprover(async ({ gw, approver, admin, approvalRows }) => {
      await gw.classifyRequest(newTurn(FIX));
      await waitFor(() => approver.pending.size === 1);
      await admin({ op: "approve", approval_id: [...approver.pending.keys()][0] });
      await gw.approvalsSettled();
      assert.equal((await gw.runTool("echo approved")).event.envelope, "WriteCapable");
      c.edit("Remediation", { envelope: "ExecuteLocal" });
      await gw.classifyRequest(newTurn("try again"));
      assert.notEqual((await gw.runTool("echo next")).event.envelope, "WriteCapable");
      assert.deepEqual(carriedRows(approvalRows), []);
    }, { env: { AXIS_CATALOG: c.catalog } });
  } finally {
    await c.done();
  }
});

test("an edit narrowing the approved lease's row: the writer revokes it at the next call, and the turn is admitted again under the narrowed row and asks again", async () => {
  const c = await editableCatalog();
  try {
    await withApprover(async ({ gw, env, approver, admin, approvalRows }) => {
      await gw.classifyRequest(newTurn(FIX));
      await waitFor(() => approver.pending.size === 1);
      await admin({ op: "approve", approval_id: [...approver.pending.keys()][0] });
      await gw.approvalsSettled();
      const approved = await gw.runTool("echo approved");
      assert.equal(approved.event.envelope, "WriteCapable");

      c.edit("Testing", { envelope: "ReadOnly", axis: [] });
      assert.equal((await gw.runTool("echo other")).event.lease_id, approved.event.lease_id, "another row's edit leaves it");

      c.edit("Remediation", { envelope: "ExecuteLocal" });
      const after = await gw.runTool("echo after");
      assert.equal(after.ran, true, "run once more on the re-admitted lease");
      assert.equal(after.event.envelope, "ReadOnly", "held until approved again");
      assert.notEqual(after.event.lease_id, approved.event.lease_id);
      const db = new Database(env.AUDIT_DB, { readonly: true });
      const epochOf = (id) => db.prepare("SELECT lease_epoch FROM leases WHERE lease_id = ?").get(id).lease_epoch;
      assert.equal(epochOf(after.event.lease_id), epochOf(approved.event.lease_id) + 1, "the re-admitted lease is the next version");
      const changed = db.prepare("SELECT data FROM events WHERE event = 'axis.authority.changed'").all().map((r) => JSON.parse(r.data));
      const refused = db
        .prepare("SELECT data FROM events WHERE event = 'axis.toolcall'")
        .all()
        .map((r) => JSON.parse(r.data))
        .filter((e) => e.block_reason === "authority_changed");
      db.close();
      // The turn's lease and its Remediation child: every lease under the narrowed row, and only those.
      assert.ok(changed.some((x) => x.lease_id === approved.event.lease_id));
      for (const x of changed) {
        assert.deepEqual([x.label, x.reason], ["Remediation", "envelope_narrowed"]);
        assert.deepEqual(x.changed, { field: "envelope", granted: "WriteCapable", current: "ExecuteLocal" });
      }
      assert.equal(refused.length, 1);
      await waitFor(() => approver.pending.size === 1);
      assert.equal(approvalRows().filter((r) => r.event === "axis.approval.pending").length, 2, "asked again");

      await admin({ op: "approve", approval_id: [...approver.pending.keys()][0] });
      await gw.approvalsSettled();
      assert.equal((await gw.runTool("echo again")).event.envelope, "ExecuteLocal", "no wider than the row is now");
    }, { env: { AXIS_CATALOG: c.catalog, GAS_HOLD_WAIT_S: "0" } });
  } finally {
    await c.done();
  }
});

test("without tools offered first, a tool-less request is still a turn (as before)", async () => {
  await withApprover(async ({ gw }) => {
    const first = await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    const second = await gw.classifyRequest(newTurn("investigate the logs"));
    assert.equal(second.classified, true);
    assert.equal(second.turn, first.turn + 1);
  });
});

test("denied or expired, a failed call says the turn stays ReadOnly, not to wait; the next turn starts with no hold", async () => {
  await withApprover(async ({ gw, approver, admin }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    await admin({ op: "deny", approval_id: id, reason: "not today" });
    await gw.approvalsSettled();
    const failed = await gw.runTool("touch notes.md", deniedWrite);
    assert.ok(
      failed.mcpText.endsWith(`, and approval ${id} was denied by bob: the turn stays ReadOnly; there is nothing to run for it: tell the user it was denied, and do not try it another way]`),
      failed.mcpText,
    );
    assert.doesNotMatch(failed.mcpText, /wait for/);

    await gw.classifyRequest(newTurn("investigate the logs"));
    await gw.runTool("echo next");
    assert.equal(gw.identity.held, null);
  });
  await withApprover(
    async ({ gw, approver }) => {
      await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
      await waitFor(() => approver.pending.size === 1);
      await waitFor(() => approver.pending.size === 0);
      await gw.approvalsSettled();
      assert.match(
        (await gw.runTool("touch notes.md", deniedWrite)).mcpText,
        /and approval [0-9a-f-]{36} expired with no decision: the turn stays ReadOnly; nothing of it runs: tell the user, who can ask again, and do not try it another way\]$/,
      );
    },
    { timeoutS: 0.2 },
  );
});

test("with no approver service, a held turn's failed call says it needs one and stays ReadOnly", async () => {
  const dir = await mkdtemp(join(tmpdir(), "no-approver-"));
  const gw = createUnifiedGateway({
    env: {
      AUDIT_DB: join(dir, "audit.db"),
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: `noappr-${randomUUID().slice(0, 8)}`,
      AXIS_USER: "alice",
      GAS_SELECTOR: "keyword",
      GAS_POLICY_ENGINES: "none",
    },
    exec: okExec,
  });
  try {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    const failed = await gw.runTool("touch notes.md", deniedWrite);
    assert.equal(failed.event.envelope, "ReadOnly");
    assert.match(failed.mcpText, /asked for WriteCapable( \([^)]+\))?, which needs an approver's decision, and no approver service is set: the turn stays ReadOnly; nothing of it runs: tell the user\]$/);
    assert.equal(gw.identity.held.state, "no_approver");
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("an approval for a turn the user has moved past is stale and mints nothing", async () => {
  await withApprover(async ({ gw, env, approver, admin, approvalRows }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    await waitFor(() => approver.pending.size === 1);
    const [id] = approver.pending.keys();
    await gw.classifyRequest(newTurn("investigate the logs"));
    await admin({ op: "approve", approval_id: id });
    await gw.approvalsSettled();
    assert.equal(approvalRows().find((r) => r.event === "axis.approval.decided").outcome, "stale");
    const db = new Database(env.AUDIT_DB, { readonly: true });
    assert.equal(db.prepare("SELECT COUNT(*) n FROM leases WHERE envelope='WriteCapable'").get().n, 0);
    db.close();
  });
});

test("a held turn the harness re-sends stays the one held turn: no second hold, no second approval request", async () => {
  const api = await startFakeAnthropic();
  const upstream = { LEMON_UPSTREAM: api.url, LEMON_TRANSLATE_LOCAL: "0", DEVICE_SAMPLE_INTERVAL_MS: "0" };
  try {
    await withApprover(
      async ({ gw, env, approver, admin, approvalRows }) => {
        await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
        const post = async () => {
          const res = await fetch(`http://127.0.0.1:${gw.httpServer.address().port}/v1/messages`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ model: "m", max_tokens: 16, messages: [{ role: "user", content: "apply the fix and patch the production file" }] }),
          });
          await res.text();
          return res.status;
        };
        try {
          assert.equal(await post(), 200);
          const held = gw.identity.turnLeaseId;
          await waitFor(() => approver.pending.size === 1);
          assert.equal(await post(), 200);
          assert.equal(gw.identity.turnLeaseId, held);
          assert.equal((await gw.runTool("echo attempt")).event.envelope, "ReadOnly");
          assert.equal(approver.pending.size, 1);
          assert.deepEqual(approvalRows().map((r) => [r.event, r.held_lease_id]), [["axis.approval.pending", held]]);
          const db = new Database(env.AUDIT_DB, { readonly: true });
          try {
            const root = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").get().lease_id;
            assert.deepEqual(db.prepare("SELECT lease_id, envelope FROM leases WHERE parent_lease_id = ?").all(root), [{ lease_id: held, envelope: "ReadOnly" }]);
            assert.equal(db.prepare("SELECT COUNT(*) n FROM events WHERE event = 'llm.turn_classified'").get().n, 1);
          } finally {
            db.close();
          }

          // The approval asked for on the first send still decides that turn.
          const [id] = approver.pending.keys();
          await admin({ op: "approve", approval_id: id });
          await gw.approvalsSettled();
          assert.equal(approvalRows().find((r) => r.event === "axis.approval.decided").outcome, "approved");
          assert.equal((await gw.runTool("echo after")).event.envelope, "WriteCapable");
        } finally {
          await new Promise((r) => gw.httpServer.close(r));
        }
      },
      { env: upstream },
    );
  } finally {
    await api.close();
  }
});

const approverLog = (logPath) => readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
const gasApprove = (sockets, ...args) =>
  promisify(execFile)(process.execPath, [GAS_APPROVE, ...args], {
    env: { ...process.env, APPROVER_ADMIN_SOCKET: sockets.admin, SUDO_USER: "bob" },
  }).then(
    (r) => ({ code: 0, ...r }),
    (e) => ({ code: e.code, stdout: e.stdout, stderr: e.stderr }),
  );

test("the real approver refuses unknown kinds and incomplete or misbound outside actions", async () => {
  await withApprover(async ({ sockets }) => {
    for (const kind of ["unknown", null, "outside_call"]) {
      const approval = { approval_id: randomUUID(), session: "s", kind, turn: 1 };
      const reply = await requestOnce(sockets.gateway, { op: "request", approval });
      assert.equal(reply.type, "error", `kind ${kind} must not become a turn`);
    }
  });
});

test("outside approval over both sockets: show the entire action, require its digest, and log no arguments", async () => {
  await withApprover(async ({ sockets, env, admin, approver, logPath }) => {
    const client = approvalClientFromEnv(env);
    const digest = (data) => `sha256:${createHash("sha256").update(canonicalJson(data)).digest("hex")}`;
    const to = "test-recipient";
    const call = {
      offered: "example__send", server: "example", tool: "send", tool_digest: digest("tool"),
      row: "Send", lease_id: "lease-1", catalog_digest: digest("catalog"), reason: "destination_held",
      args: { to, memo: `${"a".repeat(1400)}\u202ecomplete-action` },
      destinations: [{ arg: "to", value: to, reason: "destination_not_from_user" }],
    };
    const action = { approval_id: randomUUID(), session: "s", turn: 1, call };
    const approval = { ...action, kind: "outside_call", call_digest: digest(action) };
    try {
      const decision = client.request(approval);
      await waitFor(() => approver.pending.size === 1);
      const [listed] = (await admin({ op: "list" })).pending;
      assert.equal(listed.kind, "outside_call");
      assert.equal(listed.call_digest, undefined);
      assert.equal(listed.call.args, undefined);
      const id = action.approval_id;
      const show = await gasApprove(sockets, "show", id);
      assert.equal(show.code, 0);
      for (const s of [call.offered, "Send", to, "complete-action", "rest of this turn", approval.call_digest]) {
        assert.ok(show.stdout.includes(s), `show should include ${s}`);
      }
      assert.doesNotMatch(show.stdout, /\u202e/);
      for (const plan_digest of [undefined, digest("other")]) {
        assert.equal((await admin({ op: "approve", approval_id: id, plan_digest })).type, "error");
      }
      assert.equal((await gasApprove(sockets, "approve", id, approval.call_digest)).code, 0);
      const reply = await decision;
      assert.deepEqual([reply.decision, reply.call_digest], ["approved", approval.call_digest]);
      const tampered = { ...approval, call: { ...call, args: { to: "changed" } } };
      assert.equal((await requestOnce(sockets.gateway, { op: "request", approval: tampered })).type, "error");
      const again = { ...action, approval_id: randomUUID() };
      const denied = client.request({ ...again, kind: "outside_call", call_digest: digest(again) });
      await waitFor(() => approver.pending.size === 1);
      assert.equal((await gasApprove(sockets, "deny", again.approval_id)).code, 0);
      assert.equal((await denied).decision, "denied");
      assert.doesNotMatch(JSON.stringify(approverLog(logPath)), /test-recipient|complete-action/);
    } finally {
      client.close();
    }
  });
});

test("stop revokes the session's leases, says how many, and the next call refuses", async () => {
  await withApprover(async ({ gw, env, admin, approvalRows, logPath }) => {
    await gw.classifyRequest(newTurn("run the build"));
    assert.equal((await gw.runTool("echo before")).ran, true);
    const reply = await admin({ op: "stop", session: env.AXIS_SESSION, reason: "runaway" });
    await waitFor(() => approvalRows().some((r) => r.event === "axis.approval.stop"));
    await gw.approvalsSettled();
    const blocked = await gw.runTool("echo after");
    assert.equal(blocked.ran, false);
    assert.equal(blocked.event.admission.reason, "lease_revoked");
    const stop = approvalRows().find((r) => r.event === "axis.approval.stop");
    assert.equal(stop.approver, "bob");
    assert.ok(stop.revoked.length >= 2);
    assert.deepEqual(reply, { type: "ok", stopped: true, session: env.AXIS_SESSION, gateways: 1, answered: 1, held: 1, revoked: stop.revoked.length });
    const [sent] = approverLog(logPath).filter((e) => e.type === "stop");
    const [logged] = approverLog(logPath).filter((e) => e.type === "stop_outcome");
    assert.equal(sent.session, env.AXIS_SESSION);
    assert.equal(sent.reason, "runaway");
    assert.deepEqual([logged.stop_id, logged.session], [sent.stop_id, env.AXIS_SESSION]);
    assert.deepEqual(logged.outcome, { result: "stopped", gateways: 1, answered: 1, held: 1, revoked: stop.revoked.length });
  });
});

test("gas-approve stop of the session prints how many leases were revoked and exits 0", async () => {
  await withApprover(async ({ gw, env, sockets, approvalRows }) => {
    await gw.classifyRequest(newTurn("run the build"));
    assert.equal((await gw.runTool("echo before")).ran, true);
    const out = await gasApprove(sockets, "stop", env.AXIS_SESSION, "runaway");
    await waitFor(() => approvalRows().some((r) => r.event === "axis.approval.stop"));
    await gw.approvalsSettled();
    const stop = approvalRows().find((r) => r.event === "axis.approval.stop");
    assert.equal(out.code, 0, out.stderr);
    assert.equal(out.stdout, `stopped ${env.AXIS_SESSION}: ${stop.revoked.length} lease(s) revoked\n`);
  });
});

const stagingRows = (env, kind) => {
  const db = new Database(env.AUDIT_DB, { readonly: true });
  const rows = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(`axis.staging.${kind}`).map((r) => JSON.parse(r.data));
  db.close();
  return rows;
};

test("hold puts the session's releases before an approver, is confirmed once written, and unhold lifts it", async () => {
  await withApprover(
    async ({ gw, env, admin, sockets, logPath }) => {
      await gw.classifyRequest(newTurn("run the build"));
      assert.equal((await gw.runTool("echo before")).ran, true);
      assert.match((await admin({ op: "hold", session: env.AXIS_SESSION })).error, /a hold needs a written reason/);
      const reply = await admin({ op: "hold", session: env.AXIS_SESSION, reason: "suspected exfiltration" });
      assert.deepEqual(reply, { type: "ok", session: env.AXIS_SESSION, outcome: "held", gateways: 1, answered: 1, applied: 1 });
      const [put] = stagingRows(env, "hold");
      assert.deepEqual([put.by, put.reason], ["bob", "suspected exfiltration"]);
      const [sent] = approverLog(logPath).filter((e) => e.type === "hold");
      assert.equal(put.hold_id, sent.hold_id, "the gateway keeps the approver's hold id");
      assert.equal((await admin({ op: "hold", session: env.AXIS_SESSION, reason: "and again, later" })).outcome, "already_held");
      assert.equal((await gw.runTool("echo while held")).ran, true, "the agent keeps working");

      const out = await gasApprove(sockets, "unhold", env.AXIS_SESSION, "checked, nothing left");
      assert.equal(out.code, 0, out.stderr);
      assert.equal(out.stdout, `lifted the hold on ${env.AXIS_SESSION}'s releases; releases already waiting still wait for their decision\n`);
      assert.deepEqual(stagingRows(env, "unhold").map((e) => [e.hold_id, e.by, e.held_by]), [[put.hold_id, "bob", "bob"]]);
      assert.equal((await admin({ op: "unhold", session: env.AXIS_SESSION, reason: "once more" })).outcome, "not_held");
      assert.deepEqual(
        approverLog(logPath).filter((e) => e.type === "hold_outcome").map((e) => e.outcome.result),
        ["held", "already_held"],
      );
    },
    {
      env: { GAS_TURN_STAGING: "on" },
      prepare: async (dir) => {
        const path = join(dir, "staging.json");
        const catalog = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
        await writeFile(path, JSON.stringify({ ...catalog, schema_version: 3 }));
        return { AXIS_CATALOG: path };
      },
    },
  );
});

test("a hold where the gateway does not stage releases, or of a session no gateway has, is an error", async () => {
  await withApprover(async ({ gw, env, admin, sockets }) => {
    await gw.classifyRequest(newTurn("run the build"));
    assert.equal((await gw.runTool("echo before")).ran, true);
    const off = await admin({ op: "hold", session: env.AXIS_SESSION, reason: "suspected exfiltration" });
    assert.match(off.error, /does not stage releases \(GAS_TURN_STAGING\)/);
    assert.deepEqual(off.hold, { result: "staging_off", gateways: 1, answered: 1, applied: 0 });
    const out = await gasApprove(sockets, "hold", "SESSION", "suspected exfiltration");
    assert.deepEqual([out.code, out.stderr], [1, "gas-approve: no gateway has session SESSION\n"]);
  }, { env: { GAS_TURN_STAGING: "off" } });
});

test("a failed hold leaves pending releases intact; only a confirmed hold denies earlier releases", async () => {
  await withApprover(async ({ sockets, approver, admin, logPath }) => {
    const socket = net.createConnection(sockets.gateway);
    const heard = [];
    let applied = false;
    readLines(socket, (m) => {
      heard.push(m);
      if (m.type === "hold") send(socket, { op: "holding", hold_id: m.hold_id, held: true, applied, outcome: applied ? "held" : "hold_failed" });
    });
    await new Promise((r) => socket.on("connect", r));
    const changes = {
      digest: `sha256:${"b".repeat(64)}`,
      counts: { added: 0, modified: 1, deleted: 0 },
      files: [{ path: "src/a.js", change: "modified", before: 2, after: 4, shown: "diff", advice: null }],
      files_total: 1,
      diff: "--- a/src/a.js\n+++ b/src/a.js\n-a\n+dev\n",
      clipped: false,
      advice: null,
    };
    const release = { staging_id: "s1-abc", by: "agent", from_session: "s", from_turn: 2, base_generation: 0, generation: 1, marked: false };
    const requester = { uid: 1000, user: "alice", source: "kernel" };
    const ask = (approval) => send(socket, { op: "request", approval: { session: "s", turn: 3, kind: "release", changes, requester, ...approval } });
    ask({ approval_id: "before", release });
    ask({ approval_id: "other", release, session: "t" });
    await waitFor(() => approver.pending.size === 2);

    const failed = await admin({ op: "hold", session: "s", reason: "store write fails" });
    assert.equal(failed.hold.result, "hold_failed");
    assert.deepEqual([...approver.pending.keys()], ["before", "other"]);
    assert.equal(heard.some((m) => m.type === "decision"), false);
    applied = true;
    const reply = await admin({ op: "hold", session: "s", reason: "suspected exfiltration" });
    assert.equal(reply.outcome, "held");
    await waitFor(() => heard.some((m) => m.type === "decision"));
    const denied = heard.find((m) => m.type === "decision");
    assert.deepEqual([denied.approval_id, denied.decision, denied.reason], ["before", "denied", "held"]);
    assert.deepEqual([...approver.pending.keys()], ["other"], "another session's release is untouched");

    ask({ approval_id: "under", release: { ...release, held: true } });
    await waitFor(() => approver.pending.has("under"));
    const pendingLog = (id) => approverLog(logPath).find((e) => e.type === "pending" && e.approval_id === id);
    assert.equal(pendingLog("before").self_approvable, true);
    assert.equal(pendingLog("under").self_approvable, "session_held");
    assert.equal(pendingLog("under").release.held, true);
    assert.match((await gasApprove(sockets, "list")).stdout, /under {2}session=s .*\n.*the work's releases are on hold \(gas-approve hold\)/);
    socket.destroy();
  });
});

test("a hold no gateway confirmed denies nothing: one not written, and one whose gateway went away", async () => {
  for (const answer of ["not_applied", "gone"]) {
    await withApprover(async ({ sockets, approver, admin }) => {
      // `socket` asked the release; with "gone", the gateway that holds the
      // session's work is another, which goes away instead of answering.
      const socket = net.createConnection(sockets.gateway);
      const holder = answer === "gone" ? net.createConnection(sockets.gateway) : null;
      const heard = [];
      readLines(socket, (m) => {
        heard.push(m);
        if (m.type !== "hold") return;
        if (holder) send(socket, { op: "holding", hold_id: m.hold_id, held: false });
        else send(socket, { op: "holding", hold_id: m.hold_id, held: true, applied: false, outcome: "hold_not_written" });
      });
      if (holder) readLines(holder, (m) => m.type === "hold" && holder.destroy());
      await Promise.all([socket, holder].filter(Boolean).map((s) => new Promise((r) => s.on("connect", r))));
      const changes = { digest: `sha256:${"c".repeat(64)}`, counts: { added: 0, modified: 1, deleted: 0 }, files: [], files_total: 1, diff: "", clipped: false, advice: null };
      const release = { staging_id: "s1-abc", by: "agent", from_session: "s", from_turn: 2, base_generation: 0, generation: 1, marked: false };
      send(socket, { op: "request", approval: { approval_id: "before", session: "s", turn: 3, kind: "release", changes, release } });
      await waitFor(() => approver.pending.has("before"));

      const reply = await admin({ op: "hold", session: "s", reason: "suspected exfiltration" });
      assert.equal(reply.type, "error", answer);
      assert.equal(reply.hold.applied, 0, answer);
      assert.deepEqual([...approver.pending.keys()], ["before"], `${answer}: the release asked before stays pending`);
      assert.equal(heard.some((m) => m.type === "decision"), false, `${answer}: nothing was decided`);
      socket.destroy();
    });
  }
});

test("a stop for a session no gateway has is an error, revokes nothing, and gas-approve exits non-zero", async () => {
  await withApprover(async ({ gw, admin, sockets, approvalRows, logPath }) => {
    await gw.classifyRequest(newTurn("run the build"));
    assert.equal((await gw.runTool("echo before")).ran, true);
    const reply = await admin({ op: "stop", session: "SESSION" });
    assert.deepEqual(reply, {
      type: "error",
      error: "no gateway has session SESSION",
      stop: { result: "no_session", gateways: 1, answered: 1, held: 0, revoked: 0 },
    });
    const out = await gasApprove(sockets, "stop", "SESSION");
    assert.equal(out.code, 1);
    assert.equal(out.stdout, "");
    assert.equal(out.stderr, "gas-approve: no gateway has session SESSION\n");
    await gw.approvalsSettled();
    assert.equal((await gw.runTool("echo after")).ran, true, "the gateway's own session still runs");
    assert.equal(approvalRows().filter((r) => r.event === "axis.approval.stop").length, 0);
    const logged = approverLog(logPath).filter((e) => e.type === "stop_outcome");
    assert.deepEqual(logged.map((e) => [e.session, e.outcome.result]), [["SESSION", "no_session"], ["SESSION", "no_session"]]);
  });
});

test("a stop before the session's first turn is an error: there is no work to stop, and the next turn runs", async () => {
  await withApprover(async ({ gw, env, admin, sockets, approvalRows, logPath }) => {
    const reply = await admin({ op: "stop", session: env.AXIS_SESSION, reason: "early" });
    const error = `session ${env.AXIS_SESSION} has no work yet, so nothing was stopped, and its later turns are not held back`;
    assert.deepEqual(reply, { type: "error", error, stop: { result: "no_work", gateways: 1, answered: 1, held: 0, revoked: 0 } });
    const out = await gasApprove(sockets, "stop", env.AXIS_SESSION, "early");
    assert.deepEqual([out.code, out.stdout, out.stderr], [1, "", `gas-approve: ${error}\n`]);
    await gw.approvalsSettled();
    assert.equal(approvalRows().filter((r) => r.event === "axis.approval.stop").length, 0);
    const logged = approverLog(logPath).filter((e) => e.type === "stop_outcome");
    assert.deepEqual(logged.map((e) => e.outcome.result), ["no_work", "no_work"]);

    await gw.classifyRequest(newTurn("run the build"));
    assert.equal((await gw.runTool("echo after")).ran, true);
    assert.equal((await admin({ op: "stop", session: env.AXIS_SESSION })).stopped, true, "once it has work, a stop stops it");
  });
});

test("the approver logs a stop when it sends it, before any gateway answers", async () => {
  await withApprover(
    async ({ admin, sockets, logPath }) => {
      const silent = net.createConnection(sockets.gateway);
      const heard = [];
      let greeted = 0;
      readLines(silent, (msg) => (msg.type === "stop" ? heard.push(msg) : (greeted += 1)));
      silent.on("connect", () => send(silent, { op: "hello" }));
      await waitFor(() => greeted === 1);
      const reply = admin({ op: "stop", session: "s1", reason: "runaway" });
      await waitFor(() => heard.length === 1);
      const sent = approverLog(logPath).filter((e) => e.type === "stop");
      assert.deepEqual(sent.map((e) => [e.stop_id, e.session, e.reason]), [[heard[0].stop_id, "s1", "runaway"]]);
      assert.equal(approverLog(logPath).filter((e) => e.type === "stop_outcome").length, 0, "no outcome yet");
      send(silent, { op: "stopped", stop_id: heard[0].stop_id, held: true, revoked: 2 });
      assert.equal((await reply).stopped, true);
      silent.destroy();
    },
    { approverOpts: { stopReportS: 30 }, env: { APPROVER_GATEWAY_SOCKET: "" } },
  );
});

test("a stop no gateway answers is not confirmed: a silent one, one that closes first, or none at all", async () => {
  await withApprover(
    async ({ admin, sockets, logPath }) => {
      assert.deepEqual(await admin({ op: "stop", session: "s1" }), {
        type: "error",
        error: "no gateway has session s1",
        stop: { result: "no_session", gateways: 0, answered: 0, held: 0, revoked: 0 },
      });

      const silent = net.createConnection(sockets.gateway);
      const closing = net.createConnection(sockets.gateway);
      const heard = [];
      let greeted = 0;
      readLines(silent, (msg) => (msg.type === "stop" ? heard.push(msg) : (greeted += 1)));
      readLines(closing, (msg) => (msg.type === "stop" ? closing.destroy() : (greeted += 1)));
      for (const s of [silent, closing]) s.on("connect", () => send(s, { op: "hello" }));
      await waitFor(() => greeted === 2);
      const reply = await admin({ op: "stop", session: "s1" });
      assert.deepEqual(reply, {
        type: "error",
        error: "no gateway confirmed stopping session s1 (2 of 2 gateway connection(s) did not answer within 0.2s)",
        stop: { result: "unanswered", gateways: 2, answered: 0, held: 0, revoked: 0 },
      });
      assert.equal(heard.length, 1, "the stop was sent");
      send(silent, { op: "stopped", stop_id: heard[0].stop_id, held: true, revoked: 3 });

      const out = await gasApprove(sockets, "stop", "s1");
      assert.equal(out.code, 1);
      assert.match(out.stderr, /^gas-approve: no gateway confirmed stopping session s1 \(1 of 1 gateway connection\(s\) did not answer within 0\.2s\)\n$/);
      silent.destroy();
      const logged = approverLog(logPath).filter((e) => e.type === "stop_outcome");
      assert.deepEqual(logged.map((e) => e.outcome.result), ["no_session", "unanswered", "unanswered"]);
    },
    { approverOpts: { stopReportS: 0.2 }, env: { APPROVER_GATEWAY_SOCKET: "" } },
  );
});

test("the gateway socket cannot approve, deny, or stop", async () => {
  await withApprover(async ({ sockets }) => {
    for (const op of ["approve", "deny", "stop", "list"]) {
      const reply = await requestOnce(sockets.gateway, { op, approval_id: "x", session: "s", approver: "mallory" });
      assert.equal(reply.error, "not allowed on the gateway socket", op);
    }
  });
});

test("a gateway connection closing abandons its pending requests", async () => {
  await withApprover(async ({ approver, sockets }) => {
    const socket = net.createConnection(sockets.gateway);
    const queued = new Promise((resolve) => readLines(socket, resolve));
    socket.on("connect", () => send(socket, { op: "request", approval: { approval_id: "a1", session: "s" } }));
    assert.equal((await queued).type, "queued");
    socket.destroy();
    await waitFor(() => approver.pending.size === 0);
  });
});

test("--clear-taint is refused on a held command or fetch and on a cleared taint, and an approve is answered with what the gateway did with it", async () => {
  await withApprover(
    async ({ admin, sockets }) => {
      const taint = { taint_id: "t", since_turn: 2, reasons: ["outside_source"], tools: ["mcp__qa__ask"], rule_ids: [], evidence: [] };
      const reports = { t1: { cleared: true }, t2: { cleared: false, why: "the session's taint was already cleared" } };
      const socket = net.createConnection(sockets.gateway);
      const queued = new Set();
      readLines(socket, (msg) => {
        if (msg.type === "queued") queued.add(msg.approval_id);
        if (msg.type === "decision" && msg.clear_taint && reports[msg.approval_id]) {
          send(socket, { op: "applied", approval_id: msg.approval_id, clear_taint: reports[msg.approval_id] });
        }
      });
      await new Promise((r) => socket.on("connect", r));
      const ask = (approval) => send(socket, { op: "request", approval: { session: "s", turn: 3, taint, ...approval } });
      ask({ approval_id: "c1", kind: "command", command: "rm -rf build" });
      ask({ approval_id: "f1", kind: "web_fetch", url: "https://example.com/" });
      ask({ approval_id: "t0", envelope: "WriteCapable", taint: { ...taint, cleared: { by: "bob", reason: "read it: docs", turn: 2, at: 1 } } });
      for (const id of ["t1", "t2", "t3"]) ask({ approval_id: id, envelope: "WriteCapable" });
      await waitFor(() => queued.size === 6);

      const clear = (id) => admin({ op: "approve", approval_id: id, clear_taint: { reason: "read the answer: plain documentation" } });
      assert.match((await clear("c1")).error, /this is a held command, and a taint is cleared on a held turn/);
      assert.match((await clear("f1")).error, /this is a held fetch, and a taint is cleared on a held turn/);
      const listed = (await admin({ op: "list" })).pending.find((p) => p.approval_id === "t0");
      assert.deepEqual(listed.taint.cleared, { by: "bob", reason: "read it: docs", turn: 2, at: 1 });
      assert.match((await clear("t0")).error, /already cleared, by bob/);

      assert.deepEqual((await clear("t1")).clear_taint, { cleared: true, why: null });
      assert.deepEqual((await clear("t2")).clear_taint, { cleared: false, why: "the session's taint was already cleared" });
      assert.deepEqual((await clear("t3")).clear_taint, { cleared: null, why: "the gateway did not say whether it cleared the taint" });
      assert.deepEqual(await admin({ op: "approve", approval_id: "c1" }), { type: "ok", approver: "bob" }, "without --clear-taint it is approved");
      socket.destroy();
    },
    { approverOpts: { clearReportS: 0.2 } },
  );
});

test("with a broker to record in, an approve that clears a taint is still answered with what the gateway did", async () => {
  const records = [];
  const recordApproval = async (r) => {
    records.push(r.approval_id);
    return { ok: true };
  };
  await withApprover(
    async ({ admin, sockets }) => {
      const taint = { taint_id: "t", since_turn: 2, reasons: ["outside_source"], tools: ["mcp__qa__ask"], rule_ids: [], evidence: [] };
      const socket = net.createConnection(sockets.gateway);
      let queued = false;
      readLines(socket, (msg) => {
        if (msg.type === "queued") queued = true;
        if (msg.type === "decision" && msg.clear_taint) send(socket, { op: "applied", approval_id: msg.approval_id, clear_taint: { cleared: true } });
      });
      await new Promise((r) => socket.on("connect", r));
      const cleared = { ...taint, cleared: { by: "bob", reason: "read it: docs", turn: 2, at: 1 } };
      send(socket, { op: "request", approval: { approval_id: "t0", session: "s", turn: 2, envelope: "WriteCapable", taint: cleared } });
      await waitFor(() => queued);
      queued = false;
      const refused = await admin({ op: "approve", approval_id: "t0", clear_taint: { reason: "read the answer: plain documentation" } });
      assert.match(refused.error, /already cleared/);
      assert.deepEqual(records, [], "a refused clear is not recorded with the broker");
      send(socket, { op: "request", approval: { approval_id: "t1", session: "s", turn: 3, envelope: "WriteCapable", taint } });
      await waitFor(() => queued);
      const reply = await admin({ op: "approve", approval_id: "t1", clear_taint: { reason: "read the answer: plain documentation" } });
      assert.deepEqual(reply, { type: "ok", approver: "bob", clear_taint: { cleared: true, why: null } });
      assert.deepEqual(records, ["t1"]);
      socket.destroy();
    },
    { approverOpts: { recordApproval, clearReportS: 0.2 } },
  );
});

test("production refuses an approver socket owned by the gateway's own uid", { skip: process.platform === "win32" && "no uids; on Windows the approver runs as the desk user" }, async () => {
  await withApprover(async ({ sockets }) => {
    const owner = statSync(sockets.gateway).uid;
    const env = { APPROVER_GATEWAY_SOCKET: sockets.gateway };
    assert.throws(
      () => approvalClientFromEnv(env, { production: true, getuid: () => owner }),
      /owned by the gateway's uid/,
    );
    const client = approvalClientFromEnv(env, { production: true, getuid: () => owner + 1 });
    client.close();
    assert.equal(approvalClientFromEnv({}, { production: true }), null);
  });
});

// A stand-in for the kernel (approverd's readPeer on Linux): the test sets the
// uid each new admin connection comes from, and the accounts' names.
function kernelPeers(names) {
  const peer = { uid: null };
  return {
    peer,
    opts: {
      readPeer: () => (peer.uid === null ? null : { uid: peer.uid, pid: process.pid }),
      lookupAccount: (uid) => (names[uid] ? { name: names[uid] } : null),
    },
  };
}

const noUids = process.platform === "win32" && "no uids: on Windows the approver records the name it is sent";

test("with the kernel naming approvers, the session's own user cannot approve its held turn, and another approver can", { skip: noUids }, async () => {
  const self = process.getuid();
  const k = kernelPeers({ [self]: "alice-desk", [self + 1]: "carol" });
  await withApprover(
    async ({ gw, approver, admin, approvalRows, logPath }) => {
      await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
      await gw.runTool("echo before");
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.deepEqual(held.requester, { uid: self, user: userInfo().username, source: "gateway_account" });

      // The name sent is not who asks: the kernel says this is the session's own uid.
      k.peer.uid = self;
      const refused = await admin({ op: "approve", approval_id: held.approval_id, approver: "carol" });
      assert.match(refused.error, /nobody approves their own request.*\(self_approval\)/);
      assert.equal(approver.pending.size, 1, "the request still waits for someone else");

      k.peer.uid = self + 1;
      assert.deepEqual(
        await admin({ op: "approve", approval_id: held.approval_id, approver: "alice-desk" }),
        { type: "ok", approver: "carol" },
      );
      await waitFor(() => approver.pending.size === 0);
      await gw.approvalsSettled();
      assert.equal((await gw.runTool("echo after")).event.envelope, "WriteCapable");
      const [pending, decided] = approvalRows();
      assert.deepEqual(pending.requester, held.requester);
      assert.equal(decided.approver, "carol");
      assert.equal(decided.approver_uid, self + 1);
      assert.equal(decided.approver_source, "kernel");
      const log = readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
      assert.deepEqual(log.map((e) => e.type), ["pending", "refused", "decision"]);
      assert.deepEqual([log[1].reason, log[1].approver_uid], ["self_approval", self]);
    },
    { approverOpts: k.opts },
  );
});

test("with the kernel naming approvers, the session's own user may still deny and stop", { skip: noUids }, async () => {
  const self = process.getuid();
  const k = kernelPeers({ [self]: "alice-desk" });
  k.peer.uid = self;
  await withApprover(
    async ({ gw, env, approver, admin, approvalRows }) => {
      await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
      await gw.runTool("echo before");
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.deepEqual(await admin({ op: "deny", approval_id: held.approval_id, reason: "not today" }), { type: "ok", approver: "alice-desk" });
      assert.equal((await admin({ op: "stop", session: env.AXIS_SESSION })).type, "ok");
      await waitFor(() => approvalRows().some((r) => r.event === "axis.approval.stop"));
      await gw.approvalsSettled();
      const decided = approvalRows().find((r) => r.event === "axis.approval.decided");
      assert.deepEqual([decided.decision, decided.approver, decided.approver_uid], ["denied", "alice-desk", self]);
      const stop = approvalRows().find((r) => r.event === "axis.approval.stop");
      assert.deepEqual([stop.approver, stop.approver_uid, stop.approver_source], ["alice-desk", self, "kernel"]);
    },
    { approverOpts: k.opts },
  );
});

test("with the kernel naming approvers, an unreadable peer decides nothing, and a request naming no requester is not approvable", { skip: noUids }, async () => {
  const k = kernelPeers({});
  await withApprover(
    async ({ approver, admin, sockets }) => {
      const socket = net.createConnection(sockets.gateway);
      const queued = new Promise((resolve) => readLines(socket, resolve));
      socket.on("connect", () => send(socket, { op: "request", approval: { approval_id: "a1", session: "s" } }));
      assert.equal((await queued).type, "queued");

      k.peer.uid = null;
      for (const op of ["approve", "deny"]) {
        assert.match((await admin({ op, approval_id: "a1" })).error, /\(approver_unidentified\)/, op);
      }
      assert.match((await admin({ op: "stop", session: "s" })).error, /\(approver_unidentified\)/);
      k.peer.uid = process.getuid() + 1;
      assert.match((await admin({ op: "approve", approval_id: "a1" })).error, /\(requester_unknown\)/);
      assert.equal(approver.pending.size, 1);
      socket.destroy();
    },
    { approverOpts: k.opts },
  );
});
