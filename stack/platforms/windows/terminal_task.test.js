// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import Database from "better-sqlite3";

import { FRAME, FrameReader, encodeFrame } from "../../isolation_sandbox/client/terminal.js";

const script = fileURLToPath(new URL("./terminal_task.mjs", import.meta.url));

function run(t, contents) {
  const dir = mkdtempSync(join(tmpdir(), "gas-task-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const tasks = join(dir, "tasks.json");
  writeFileSync(tasks, contents, "utf8");
  const socket = process.platform === "win32" ? `\\\\.\\pipe\\gas-task-${randomUUID()}` : join(dir, "absent.sock");
  const result = spawnSync(process.execPath, [script, "--socket", socket, "--db", join(dir, "audit.db"), "--tasks", tasks], {
    encoding: "utf8",
    timeout: 5000,
  });
  if (result.error) throw result.error;
  assert.equal(result.status, 2, result.stderr);
  return result.stderr;
}

test("terminal_task rejects malformed JSON, empty lists and blank tasks before attaching", (t) => {
  for (const contents of ["{", "[]", '["Say hello","  "]']) {
    assert.match(run(t, contents), /^usage: node terminal_task\.mjs/m);
  }
});

test("terminal_task accepts a UTF-8 BOM and reports an unavailable terminal helper", (t) => {
  const error = run(t, '\uFEFF["Say bonjour à Montréal"]');
  assert.match(error, /the helper refused the attach: .*ENOENT/);
});

// A harness's terminal as far as the script drives it, behind the helper's
// frames: the first-run screen, the prompt, /mcp listing the gateway's server
// connected, and a task. `onTask(insert)` is what the task does to the ledger.
async function session(t, { tasks = ["Say hello"], onTask = () => {}, exitAtOnce = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "gas-task-session-"));
  const dbPath = join(dir, "audit.db");
  const db = new Database(dbPath);
  db.exec("CREATE TABLE events (id INTEGER PRIMARY KEY, event TEXT, session TEXT, data TEXT)");
  const insert = (event, data = {}) => db.prepare("INSERT INTO events (event, session, data) VALUES (?, 'task', ?)").run(event, JSON.stringify(data));
  const socketPath = process.platform === "win32" ? `\\\\.\\pipe\\gas-task-${randomUUID()}` : join(dir, "terminal.sock");
  const tasksFile = join(dir, "tasks.json");
  writeFileSync(tasksFile, JSON.stringify(tasks));

  const server = net.createServer((socket) => {
    const reader = new FrameReader();
    let head = Buffer.alloc(0);
    let phase = null;
    const say = (text) => socket.write(encodeFrame(FRAME.DATA, text));
    const step = (keys) => {
      if (phase === "first-run" && keys === "\r") {
        say("? for shortcuts\r\n");
        phase = "prompt";
      } else if (phase === "prompt" && keys === "/mcp") {
        phase = "typed";
      } else if (phase === "typed" && keys === "\r") {
        say("\u2714 axis connected\r\n");
        phase = "listed";
      } else if (phase === "listed" && keys === "\x1b") {
        say("? for shortcuts\r\n");
        phase = "ready";
      } else if (phase === "ready" && keys === "\r") {
        onTask(insert);
        say("? for shortcuts\r\n");
      }
    };
    socket.on("data", (chunk) => {
      let frames = chunk;
      if (phase === null) {
        head = Buffer.concat([head, chunk]);
        const newline = head.indexOf(0x0a);
        if (newline === -1) return;
        frames = head.subarray(newline + 1);
        socket.write(`${JSON.stringify({ status: "ok", body: { sandbox_id: "sb-1", pid: 1 } })}\n`);
        if (exitAtOnce) {
          phase = "ended";
          socket.write(encodeFrame(FRAME.EXIT, Buffer.alloc(4)));
          return;
        }
        say("Choose the text style that looks best with your terminal\r\n");
        phase = "first-run";
      }
      for (const frame of reader.push(frames)) if (frame.kind === "data") step(frame.bytes.toString("utf8"));
    });
    socket.on("error", () => {});
  });
  await new Promise((resolve) => server.listen(socketPath, resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const run = (...extra) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [script, "--socket", socketPath, "--db", dbPath, "--tasks", tasksFile, "--quiet", "0.2", ...extra], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d));
      child.stderr.on("data", (d) => (stderr += d));
      const timer = setTimeout(() => child.kill(), 30_000);
      child.on("error", reject);
      child.on("close", (status) => {
        clearTimeout(timer);
        resolve({ status, stdout, stderr });
      });
    });
  return { dir, run };
}

test("terminal_task answers the first-run screen, waits for /mcp, types each task and counts its turns and run calls", async (t) => {
  const { dir, run } = await session(t, {
    onTask(insert) {
      insert("llm.turn_classified");
      insert("axis.toolcall", { decision: "allow" });
    },
  });
  const log = join(dir, "terminal.log");
  const { status, stdout, stderr } = await run("--require-toolcall", "--log", log);
  assert.equal(status, 0, stderr);
  assert.match(stdout, /^\[gas\] answering Claude Code's first-run screen: text style\|dark mode$/m);
  assert.match(stdout, /^\[gas\] task 1 typed$/m);
  assert.match(stdout, /^\[gas\] task 1 done: 1 turn\(s\) classified, 1 run call\(s\)$/m);
  assert.match(readFileSync(log, "utf8"), /for shortcuts/);
});

test("terminal_task fails a task whose model call a 4xx refused, and says why", async (t) => {
  const { run } = await session(t, { onTask: (insert) => insert("llm.request", { result: { status: 403 } }) });
  const { status, stderr } = await run();
  assert.equal(status, 1);
  assert.match(stderr, /^\[gas\] task 1: the model call failed with HTTP 403$/m);
});

test("terminal_task fails a task after a third failed model call", async (t) => {
  const { run } = await session(t, {
    onTask(insert) {
      for (let i = 0; i < 3; i++) insert("llm.request", { result: { status: 500 } });
    },
  });
  const { status, stderr } = await run();
  assert.equal(status, 1);
  assert.match(stderr, /task 1: 3 model calls failed \(HTTP 500, 500, 500\)/);
});

test("terminal_task fails, naming the exit code, when the harness's terminal ends", async (t) => {
  const { run } = await session(t, { exitAtOnce: true });
  const { status, stderr } = await run();
  assert.equal(status, 1);
  assert.match(stderr, /^\[gas\] Claude Code's prompt: the harness's terminal ended \(0\)$/m);
});
