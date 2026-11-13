// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The approver end to end through the unified gateway: a held turn is
// submitted on the gateway socket, decided on the admin socket, and the
// decision lands as a lease (or doesn't) and as axis.approval.* rows.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { statSync, readFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import net from "node:net";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { approvalClientFromEnv } from "./approval_client.js";
import { COMMAND_CHARS, startApprover } from "../approver/server.js";
import { readLines, requestOnce, send } from "../approver/protocol.js";
import { hasUnshown, shown } from "../approver/show.js";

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
  { timeoutS = 30, env: extraEnv = {}, approverOpts = {}, prepare = null } = {},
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
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    APPROVER_GATEWAY_SOCKET: sockets.gateway,
    GAS_POLICY_ENGINES: "none",
    ...extraEnv,
    ...prepared,
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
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
    LEMON_CLASSIFY_MODE: "replay",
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

test("stop revokes the session's leases; the next call refuses", async () => {
  await withApprover(async ({ gw, env, admin, approvalRows }) => {
    await gw.classifyRequest(newTurn("run the build"));
    assert.equal((await gw.runTool("echo before")).ran, true);
    const reply = await admin({ op: "stop", session: env.AXIS_SESSION, reason: "runaway" });
    assert.equal(reply.delivered, 1);
    await waitFor(() => approvalRows().some((r) => r.event === "axis.approval.stop"));
    await gw.approvalsSettled();
    const blocked = await gw.runTool("echo after");
    assert.equal(blocked.ran, false);
    assert.equal(blocked.event.admission.reason, "lease_revoked");
    const stop = approvalRows().find((r) => r.event === "axis.approval.stop");
    assert.equal(stop.approver, "bob");
    assert.ok(stop.revoked.length >= 2);
  });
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
