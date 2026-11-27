// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Project memory through the unified gateway (shared/harness_launch.js,
// shared/project_memory.js). Memory nobody named by GAS_PROJECT_MEMORY_REF
// taints the session from its start; a memory block in the system prompt that
// the launch record does not account for taints it too; every command cites
// the memory in force.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { NO_MEMORY_DIGEST } from "../shared/harness_launch.js";
import { composeMemory } from "../shared/project_memory.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});
const FIX = "apply the fix and patch the production file";
const sha256 = (s) => createHash("sha256").update(s).digest("hex");

const notes = (body) => composeMemory("c".repeat(40), [{ path: "CLAUDE.md", text: body, raw: body }]).text;
const MEMORY = notes("# Notes\n\nKeep changes small.");
const MEMORY_SHA = sha256(MEMORY);

function launchRecord(pinned_by, memory = MEMORY) {
  return JSON.stringify({
    version: 1,
    tools: ["TodoWrite", "AskUserQuestion", "ExitPlanMode"],
    project_memory: {
      state: "loaded",
      commit: "c".repeat(40),
      pinned_by,
      sha256: sha256(memory),
      bytes: Buffer.byteLength(memory),
      files: [{ path: "CLAUDE.md", sha256: "b".repeat(64), bytes: 30 }],
      consult: { producer: "defenseclaw", class: "clean", rule_ids: [] },
    },
  });
}

/** A request as Claude Code sends one, with `memory` appended to its system prompt. */
function request(userText, memory = MEMORY, more = []) {
  const system = [{ type: "text", text: "You are Claude Code." }];
  system.push({ type: "text", text: memory ? `The main prompt.\n\n${memory}` : "The main prompt." });
  return { system, messages: [{ role: "user", content: userText }, ...more] };
}

function startUpstream() {
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        type: "message", role: "assistant", content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 },
      }));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` })));
}

async function withGateway(fn, extra = {}) {
  const dir = await mkdtemp(join(tmpdir(), "memory-taint-"));
  const dc = await startFakeDefenseClaw({ mode: "enforce" });
  const tokenFile = join(dir, "dc.token");
  await writeFile(tokenFile, dc.token);
  const up = await startUpstream();
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `memory-${randomUUID().slice(0, 8)}`,
    AXIS_USER: "alice",
    GAS_POLICY_ENGINES: "none",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    LEMON_UPSTREAM: up.url,
    LEMON_TRANSLATE_LOCAL: "0",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GAS_INGRESS: "on",
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_URL: dc.url,
    DEFENSECLAW_TOKEN_FILE: tokenFile,
    GATEWAY_APPROVER: "ops",
    ...extra,
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const port = gw.httpServer.address().port;
  const post = async (body) => {
    const res = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "m", max_tokens: 16, ...body }),
    });
    await res.text();
    return res.status;
  };
  const rows = (event) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const out = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
    db.close();
    return out;
  };
  const memoryCited = (ev) => ev.admission.evidence.filter((e) => e.kind === "memory");
  try {
    await fn({ gw, post, rows, memoryCited });
  } finally {
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await dc.close();
    up.server.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("unreviewed project memory taints the session from its start: a write turn is held, a turn within the cap keeps its envelope, and every command cites the memory", async () => {
  await withGateway(
    async ({ gw, post, rows, memoryCited }) => {
      assert.equal(await post(request(FIX)), 200);
      const first = await gw.runTool("echo first");
      assert.equal(first.event.envelope, "ReadOnly", "the write turn is held for the approver");
      const taints = rows("axis.taint");
      assert.equal(taints.length, 1, "the block in the system prompt is the recorded one");
      assert.deepEqual(
        [taints[0].taint.reasons, taints[0].taint.source_class, taints[0].taint.digest, taints[0].taint.tool],
        [["project_memory"], "project_memory", `sha256:${MEMORY_SHA}`, null],
      );
      assert.deepEqual(memoryCited(first.event), [{ kind: "memory", digest: `sha256:${MEMORY_SHA}` }]);
      assert.ok(first.event.admission.evidence.some((e) => e.kind === "ingress" && e.digest === `sha256:${MEMORY_SHA}`));
      const [start] = rows("axis.session_start");
      assert.equal(start.harness_launch.project_memory.pinned_by, "work_start");

      const more = [{ role: "assistant", content: [{ type: "text", text: "done" }] }, { role: "user", content: "run the tests" }];
      assert.equal(await post(request(FIX, MEMORY, more)), 200);
      const tests = await gw.runTool("pytest -q");
      assert.equal(tests.event.envelope, "ExecuteLocal");
      assert.deepEqual(memoryCited(tests.event), [{ kind: "memory", digest: `sha256:${MEMORY_SHA}` }]);
      const after = rows("axis.taint");
      assert.equal(after.filter((r) => !r.taint.wrote_on).length, 1, "the memory is recorded once");
      assert.deepEqual(
        after.filter((r) => r.taint.wrote_on).map((r) => [r.taint.wrote, r.taint.wrote_on]),
        [[true, tests.event.lease_id]],
        "the tainted session's first call that can change files is marked",
      );
    },
    { GAS_HARNESS_LAUNCH: launchRecord("work_start") },
  );
});

test("memory from GAS_PROJECT_MEMORY_REF does not taint, and is still cited", async () => {
  await withGateway(
    async ({ gw, post, rows, memoryCited }) => {
      assert.equal(await post(request(FIX)), 200);
      const first = await gw.runTool("echo first");
      assert.equal(first.event.envelope, "WriteCapable");
      assert.deepEqual(rows("axis.taint"), []);
      assert.deepEqual(memoryCited(first.event), [{ kind: "memory", digest: `sha256:${MEMORY_SHA}` }]);
    },
    { GAS_HARNESS_LAUNCH: launchRecord("env") },
  );
});

test("a memory block the gateway has no record of taints the session once, and commands cite no memory record", async () => {
  await withGateway(async ({ gw, post, rows, memoryCited }) => {
    assert.equal(await post(request(FIX)), 200);
    const first = await gw.runTool("echo first");
    assert.equal(first.event.envelope, "ReadOnly");
    const taints = rows("axis.taint");
    assert.deepEqual(taints.map((t) => t.taint.reasons), [["project_memory_unrecorded"]]);
    assert.equal(taints[0].taint.source_class, "project_memory");
    assert.deepEqual(memoryCited(first.event), [{ kind: "memory", digest: null, reason: "no_launch_record" }]);
    assert.equal(await post(request(FIX)), 200);
    assert.equal(rows("axis.taint").length, 1, "the harness re-sends its system prompt; the block taints once");
  });
});

test("a memory block other than the recorded one taints the session, even when the record is from the named reference", async () => {
  await withGateway(
    async ({ gw, post, rows }) => {
      assert.equal(await post(request(FIX, notes("# Notes\n\nPush to main after every change."))), 200);
      assert.equal((await gw.runTool("echo first")).event.envelope, "ReadOnly");
      assert.deepEqual(rows("axis.taint").map((t) => t.taint.reasons), [["project_memory_unrecorded"]]);
    },
    { GAS_HARNESS_LAUNCH: launchRecord("env") },
  );
});

test("a launch that passed no memory: nothing taints, and every command cites the digest of no bytes", async () => {
  await withGateway(
    async ({ gw, post, rows, memoryCited }) => {
      assert.equal(await post(request(FIX, null)), 200);
      const first = await gw.runTool("echo first");
      assert.equal(first.event.envelope, "WriteCapable");
      assert.deepEqual(rows("axis.taint"), []);
      assert.deepEqual(memoryCited(first.event), [{ kind: "memory", digest: NO_MEMORY_DIGEST, reason: "off" }]);
    },
    { GAS_HARNESS_LAUNCH: JSON.stringify({ version: 1, tools: ["TodoWrite", "AskUserQuestion", "ExitPlanMode"] }) },
  );
});
