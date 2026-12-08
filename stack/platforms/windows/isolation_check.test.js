// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// isolation_check.mjs as gas.ps1 runs it: the ledger and receipts modes, one
// process each. `low` asks Windows for its integrity level, so only a Windows
// session can run it.

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import Database from "better-sqlite3";

const script = fileURLToPath(new URL("./isolation_check.mjs", import.meta.url));

function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-isolation-check-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function run(args) {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, [script, ...args], { encoding: "utf8", timeout: 20_000 }, (error, stdout, stderr) => {
      if (error && typeof error.code !== "number") reject(error);
      else resolve({ status: error ? error.code : 0, stdout, stderr });
    });
  });
}

function ledger(dir, events) {
  const path = join(dir, "audit.db");
  const db = new Database(path);
  try {
    db.exec("CREATE TABLE events (id INTEGER PRIMARY KEY, event TEXT, session TEXT, data TEXT)");
    const insert = db.prepare("INSERT INTO events (event, session, data) VALUES (?, 's', '{}')");
    for (const event of events) insert.run(event);
  } finally {
    db.close();
  }
  return path;
}

test("ledger mode passes when the broker recorded the harness start and the run calls", async (t) => {
  const path = ledger(scratch(t), ["axis.harness.redeemed", "axis.receipt.redeemed", "axis.receipt.redeemed"]);
  const { status, stdout } = await run(["ledger", "--ledger", path]);
  assert.equal(status, 0, stdout);
  assert.match(stdout, /^ok   the broker recorded the harness start's receipt: 1$/m);
  assert.match(stdout, /^ok   the broker recorded the run calls' receipts: 2$/m);
});

test("ledger mode fails, naming each check, when the broker recorded nothing", async (t) => {
  const path = ledger(scratch(t), ["llm.request"]);
  const { status, stdout } = await run(["ledger", "--ledger", path]);
  assert.equal(status, 1);
  assert.match(stdout, /^FAIL the broker recorded the harness start's receipt: 0$/m);
  assert.match(stdout, /^FAIL the broker recorded the run calls' receipts: 0$/m);
});

test("ledger mode with --harness 0 asks for the run calls only: Claude Code ran on the host", async (t) => {
  const path = ledger(scratch(t), ["axis.receipt.redeemed"]);
  const { status, stdout } = await run(["ledger", "--ledger", path, "--harness", "0"]);
  assert.equal(status, 0, stdout);
  assert.doesNotMatch(stdout, /harness start/);
  assert.match(stdout, /^ok   the broker recorded the run calls' receipts: 1$/m);

  const missing = ledger(scratch(t), ["axis.harness.redeemed"]);
  const none = await run(["ledger", "--ledger", missing, "--harness", "0"]);
  assert.equal(none.status, 1, "a harness start is no stand-in for the run calls");
});

test("an unknown mode, or none, is a usage error", async () => {
  for (const args of [[], ["bogus"]]) {
    const { status, stderr } = await run(args);
    assert.equal(status, 2);
    assert.match(stderr, /^usage: isolation_check\.mjs low\|receipts\|ledger/);
  }
});

// The helper's control socket, answering each request by its operation.
async function fakeHelper(t, dir, answer) {
  const path = process.platform === "win32" ? `\\\\.\\pipe\\gas-helper-${randomUUID()}` : join(dir, "helper.sock");
  const seen = [];
  const server = net.createServer((socket) => {
    let text = "";
    socket.on("data", (chunk) => {
      text += chunk;
      const newline = text.indexOf("\n");
      if (newline === -1) return;
      const { op } = JSON.parse(text.slice(0, newline));
      seen.push(op);
      socket.end(`${JSON.stringify(answer(op))}\n`);
    });
    socket.on("error", () => {});
  });
  await new Promise((resolve) => server.listen(path, resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return { path, seen };
}

const refuse = (message) => ({ status: "error", error: { kind: "refused", message } });

test("receipts mode passes when the helper refuses an exec without a receipt and one with a forged receipt", async (t) => {
  const dir = scratch(t);
  const helper = await fakeHelper(t, dir, (op) => {
    if (op.operation === "list") return { status: "ok", body: { handles: [{ sandbox_id: "sb-1", session_id: "s-1", receipts: true }] } };
    return op.spec.receipt ? refuse("receipt refused: the broker never minted it") : refuse("exec without a broker receipt");
  });
  const { status, stdout } = await run(["receipts", "--helper", helper.path]);
  assert.equal(status, 0, stdout);
  assert.match(stdout, /^ok   the session has a sandbox to ask about: 1 live$/m);
  assert.match(stdout, /^ok   the helper says it redeems receipts: true$/m);
  assert.match(stdout, /^ok   an exec without a receipt is refused: .*exec without a broker receipt$/m);
  assert.match(stdout, /^ok   an exec with a receipt the broker did not mint is refused: .*receipt refused/m);
  assert.deepEqual(helper.seen.map((op) => op.operation), ["list", "exec", "exec"]);
  assert.equal(helper.seen[1].spec.receipt, undefined);
  assert.equal(helper.seen[2].spec.receipt, "run:s-1:forged:0");
});

test("receipts mode fails when the helper runs either exec, or has no sandbox to ask about", async (t) => {
  const dir = scratch(t);
  const runs = await fakeHelper(t, dir, (op) =>
    op.operation === "list"
      ? { status: "ok", body: { handles: [{ sandbox_id: "sb-1", session_id: "s-1", receipts: false }] } }
      : { status: "ok", body: {} },
  );
  const ran = await run(["receipts", "--helper", runs.path]);
  assert.equal(ran.status, 1);
  assert.match(ran.stdout, /^FAIL the helper says it redeems receipts: false$/m);
  assert.match(ran.stdout, /^FAIL an exec without a receipt is refused: ran$/m);
  assert.match(ran.stdout, /^FAIL an exec with a receipt the broker did not mint is refused: ran$/m);

  const empty = await fakeHelper(t, scratch(t), (op) => (op.operation === "list" ? { status: "ok", body: { handles: [] } } : refuse("no such sandbox")));
  const none = await run(["receipts", "--helper", empty.path]);
  assert.equal(none.status, 1);
  assert.match(none.stdout, /^FAIL the session has a sandbox to ask about: 0 live$/m);
  assert.deepEqual(empty.seen.map((op) => op.operation), ["list", "exec", "exec"]);
  assert.equal(empty.seen[1].spec.sandbox_id, "none");
});
