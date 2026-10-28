// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createDebugLog, debugLogPath } from "../debug_log.js";

function withDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), "debug-log-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function fakeStderr() {
  const lines = [];
  return { lines, write: (s) => lines.push(s) };
}

test("debugLogPath: beside the ledger, another file, or off", () => {
  assert.equal(debugLogPath("/var/lib/gas/audit.db", {}), "/var/lib/gas/audit.db.log");
  assert.equal(debugLogPath(undefined, {}), "./audit.db.log");
  assert.equal(debugLogPath("/var/lib/gas/audit.db", { GATEWAY_LOG: "/tmp/gw.log" }), "/tmp/gw.log");
  assert.equal(debugLogPath("/var/lib/gas/audit.db", { GATEWAY_LOG: "off" }), null);
});

test("each line goes to stderr as before, and to the file stamped and redacted", () =>
  withDir((dir) => {
    const path = join(dir, "audit.db.log");
    const stderr = fakeStderr();
    const log = createDebugLog({ path, prefix: "[axis-mcp]", session: "cc-1", stderr });
    log("run seq=0:", "curl --token abc123 https://x -> decision=allow");
    log("catalog load failed:", "ENOENT");
    assert.deepEqual(stderr.lines, [
      "[axis-mcp] run seq=0: curl --token abc123 https://x -> decision=allow\n",
      "[axis-mcp] catalog load failed: ENOENT\n",
    ]);
    const file = readFileSync(path, "utf8").trim().split("\n");
    assert.equal(file.length, 2);
    assert.match(file[0], /^\d{4}-\d\d-\d\dT[\d:.]+Z session=cc-1 \[axis-mcp\] run seq=0: curl --token <redacted> https:\/\/x/);
    assert.ok(!file.join("\n").includes("abc123"));
    if (process.platform !== "win32") assert.equal(statMode(path), 0o600);
  }));

test("the file moves to .1 once it would pass its cap", () =>
  withDir((dir) => {
    const path = join(dir, "audit.db.log");
    const log = createDebugLog({ path, prefix: "[gateway]", maxBytes: 200, stderr: fakeStderr() });
    for (let i = 0; i < 6; i++) log(`line ${i} ${"x".repeat(40)}`);
    assert.ok(existsSync(`${path}.1`));
    assert.ok(readFileSync(path, "utf8").length <= 200);
    assert.match(readFileSync(path, "utf8"), /line 5/);
  }));

test("a file it cannot write is reported once; stderr keeps every line", () =>
  withDir((dir) => {
    const stderr = fakeStderr();
    const log = createDebugLog({ path: join(dir, "absent", "audit.db.log"), prefix: "[gateway]", stderr });
    log("one");
    log("two");
    assert.equal(stderr.lines.filter((l) => l.includes("unavailable")).length, 1);
    assert.deepEqual(stderr.lines.filter((l) => !l.includes("unavailable")), ["[gateway] one\n", "[gateway] two\n"]);
    const off = fakeStderr();
    createDebugLog({ path: null, prefix: "[gateway]", stderr: off })("only stderr");
    assert.deepEqual(off.lines, ["[gateway] only stderr\n"]);
  }));

function statMode(path) {
  return statSync(path).mode & 0o777;
}
