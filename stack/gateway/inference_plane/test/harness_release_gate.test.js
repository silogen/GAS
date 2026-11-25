// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Which harness releases get a model call (shared/harness_release.js): the
// proxy runs in this process in front of a stand-in model, with a releases
// file that pins one Claude Code release and qualifies another.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { digestFile } from "../../../shared/policy_digest.js";
import { createInferenceProxy } from "../server.js";

const PINNED = "claude-cli/2.1.121 (external, sdk-cli)";
const QUALIFIED = "claude-cli/2.1.283 (external, sdk-cli)";
const UNQUALIFIED = "claude-cli/2.1.300 (external, sdk-cli)";
const UNKNOWN = "curl/8.5.0";

function releasesFolder() {
  const dir = mkdtempSync(join(tmpdir(), "gas-release-gate-"));
  writeFileSync(join(dir, "q.json"), JSON.stringify({ version: 1, harness: "claude-code", release: "2.1.283", result: "pass" }));
  const file = join(dir, "releases.json");
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      harnesses: { "claude-code": { pinned: "2.1.121", qualified: [{ version: "2.1.283", record: "q.json", sha256: digestFile(join(dir, "q.json")) }] } },
    }),
  );
  writeFileSync(join(dir, "releases.digest"), `${digestFile(file)}\n`);
  return { dir, file };
}

function model() {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push({ ua: req.headers["user-agent"] });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ type: "message", role: "assistant", content: [{ type: "text", text: "ok" }], stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 } }));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, seen, url: `http://127.0.0.1:${server.address().port}` })));
}

const close = (server) => new Promise((r) => server.close(r));

async function withGate(env, fn) {
  const folder = releasesFolder();
  const upstream = await model();
  const events = [];
  const proxy = createInferenceProxy({
    env: { LEMON_UPSTREAM: upstream.url, LLM_SESSION: "release-gate", GAS_HARNESS_QUALIFICATION_FILE: folder.file, ...env },
    sink: { emit: (e) => events.push(e), close: () => {} },
  });
  const server = http.createServer((req, res) => proxy.handle(req, res));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const post = (ua) =>
    new Promise((resolve, reject) => {
      const headers = { "content-type": "application/json" };
      if (ua !== null) headers["user-agent"] = ua;
      const req = http.request({ host: "127.0.0.1", port: server.address().port, path: "/v1/messages", method: "POST", headers }, (res) => {
        let text = "";
        res.on("data", (c) => (text += c));
        res.on("end", () => setImmediate(() => resolve({ status: res.statusCode, body: text ? JSON.parse(text) : null })));
      });
      req.on("error", reject);
      req.end(JSON.stringify({ model: "m", messages: [{ role: "user", content: "fix the failing test" }] }));
    });
  try {
    await fn({ post, upstream, folder, events, requests: () => events.filter((e) => e.event === "llm.request") });
  } finally {
    proxy.shutdown();
    await Promise.all([server, upstream.server].map(close));
    rmSync(folder.dir, { recursive: true, force: true });
  }
}

test("record (the default outside production): every release gets its call, and each call says where its release stands", async () => {
  await withGate({}, async ({ post, upstream, events, requests }) => {
    for (const ua of [PINNED, QUALIFIED, UNQUALIFIED, UNKNOWN]) assert.equal((await post(ua)).status, 200);
    assert.equal(upstream.seen.length, 4);
    assert.deepEqual(
      requests().map((e) => [e.decision, e.harness.release?.status, e.harness.release?.version]),
      [
        ["allow", "pinned", "2.1.121"],
        ["allow", "qualified", "2.1.283"],
        ["allow", "unqualified", "2.1.300"],
        ["allow", "unidentified", null],
      ],
    );
    const start = events.find((e) => e.event === "llm.session_start");
    assert.equal(start.governance.harness_qualification.mode, "record");
    assert.equal(start.governance.ungoverned_tools, "strip-all");
    assert.match(start.governance.harness_qualification.digest, /^sha256:[0-9a-f]{64}$/);
  });
});

test("enforce, ungoverned tools stripped: only the pinned release gets a call", async () => {
  await withGate({ GAS_HARNESS_QUALIFICATION: "enforce", GAS_UNGOVERNED_TOOLS: "strip-all" }, async ({ post, upstream, requests }) => {
    assert.equal((await post(PINNED)).status, 200);
    const qualified = await post(QUALIFIED);
    assert.equal(qualified.status, 400);
    assert.equal(qualified.body.error.type, "invalid_request_error");
    assert.match(qualified.body.error.message, /claude-code 2\.1\.283 is not the pinned release \(2\.1\.121\).*GAS_UNGOVERNED_TOOLS=refuse/);
    assert.match((await post(UNQUALIFIED)).body.error.message, /nor qualified/);
    assert.match((await post(UNKNOWN)).body.error.message, /names no harness GAS knows/);
    assert.equal((await post(null)).status, 400, "no User-Agent at all");
    assert.equal(upstream.seen.length, 1, "nothing refused went upstream");
    assert.deepEqual(
      requests().map((e) => [e.decision, e.request.refusal ?? null, e.harness.release.status]),
      [
        ["allow", null, "pinned"],
        ["refused", "harness_release", "qualified"],
        ["refused", "harness_release", "unqualified"],
        ["refused", "harness_release", "unidentified"],
        ["refused", "harness_release", "unidentified"],
      ],
    );
  });
});

test("enforce behind refuse: a qualified release gets its calls too, an unqualified one still does not", async () => {
  await withGate({ GAS_HARNESS_QUALIFICATION: "enforce", GAS_UNGOVERNED_TOOLS: "refuse" }, async ({ post, upstream, events }) => {
    assert.equal((await post(QUALIFIED)).status, 200);
    assert.equal((await post(PINNED)).status, 200);
    assert.equal((await post(UNQUALIFIED)).status, 400);
    assert.equal(upstream.seen.length, 2);
    assert.equal(events.find((e) => e.event === "llm.session_start").governance.ungoverned_tools, "refuse");
  });
});

test("enforce under GAS_HARNESS=codex: codex's pinned release gets its call, Claude Code's does not", async () => {
  const folder = releasesFolder();
  writeFileSync(folder.file, JSON.stringify({ version: 1, harnesses: { "claude-code": { pinned: "2.1.121", qualified: [] }, codex: { pinned: "0.166.0", qualified: [] } } }));
  writeFileSync(join(folder.dir, "releases.digest"), `${digestFile(folder.file)}\n`);
  try {
    await withGate(
      { GAS_HARNESS: "codex", GAS_HARNESS_QUALIFICATION: "enforce", GAS_UNGOVERNED_TOOLS: "strip-all", GAS_HARNESS_QUALIFICATION_FILE: folder.file },
      async ({ post, upstream, requests }) => {
        assert.equal((await post("codex_exec/0.166.0 (Linux Unknown; x86_64) xterm-256color (codex_exec; 0.166.0)")).status, 200);
        const claude = await post(PINNED);
        assert.equal(claude.status, 400);
        assert.match(claude.body.error.message, /names claude-code 2\.1\.121, and this gateway runs codex \(GAS_HARNESS\)/);
        assert.equal((await post("codex_exec/0.167.0")).status, 400, "a codex release nobody pinned or qualified");
        assert.equal(upstream.seen.length, 1);
        assert.deepEqual(
          requests().map((e) => [e.decision, e.harness.release.status, e.harness.release.harness]),
          [
            ["allow", "pinned", "codex"],
            ["refused", "other_harness", "claude-code"],
            ["refused", "unqualified", "codex"],
          ],
        );
      },
    );
  } finally {
    rmSync(folder.dir, { recursive: true, force: true });
  }
});

test("enforce under GAS_HARNESS=copilot-cli: its calls name no release, so none gets a call", async () => {
  await withGate({ GAS_HARNESS: "copilot-cli", GAS_HARNESS_QUALIFICATION: "enforce", GAS_UNGOVERNED_TOOLS: "strip-all" }, async ({ post, upstream }) => {
    const r = await post("Anthropic/JS 0.94.0");
    assert.equal(r.status, 400);
    assert.match(r.body.error.message, /cannot tell copilot-cli's release from its model calls/);
    assert.equal(upstream.seen.length, 0);
  });
});

test("enforce with a releases file that changed after its pin: no release gets a call", async () => {
  const folder = releasesFolder();
  try {
    writeFileSync(folder.file, JSON.stringify({ version: 1, harnesses: { "claude-code": { pinned: "2.1.300", qualified: [] } } }));
    const proxy = createInferenceProxy({
      env: { GAS_HARNESS_QUALIFICATION: "enforce", GAS_HARNESS_QUALIFICATION_FILE: folder.file, LLM_SESSION: "changed" },
      sink: { emit: () => {}, close: () => {} },
    });
    const server = http.createServer((req, res) => proxy.handle(req, res));
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    try {
      const status = await new Promise((resolve, reject) => {
        const req = http.request(
          { host: "127.0.0.1", port: server.address().port, path: "/v1/messages", method: "POST", headers: { "content-type": "application/json", "user-agent": PINNED } },
          (res) => {
            res.resume();
            res.on("end", () => resolve(res.statusCode));
          },
        );
        req.on("error", reject);
        req.end(JSON.stringify({ model: "m", messages: [{ role: "user", content: "hi" }] }));
      });
      assert.equal(status, 400);
    } finally {
      proxy.shutdown();
      await close(server);
    }
  } finally {
    rmSync(folder.dir, { recursive: true, force: true });
  }
});
