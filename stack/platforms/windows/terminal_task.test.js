// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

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
