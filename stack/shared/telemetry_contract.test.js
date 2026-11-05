// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// TELEMETRY_CONTRACT.md is the only definition of event names: every event the
// stack writes must be named in it, so a reader of the contract alone sees the
// whole lifecycle. The names are read from the code that builds the rows.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { APPROVAL_EVENTS } from "../gateway/tool_plane/sqlite_events.js";

const STACK = join(dirname(fileURLToPath(import.meta.url)), "..");
const SOURCES = ["gateway", "shared", "broker", "scripts", "claude_code_hook"];
const SKIP_DIRS = new Set(["node_modules", "test", "testing", "isolation_sandbox"]);

function sourceFiles(dir) {
  let out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) out = out.concat(sourceFiles(path));
    } else if (/\.(m?js)$/.test(entry.name) && !/\.test\.m?js$/.test(entry.name)) {
      out.push(path);
    }
  }
  return out;
}

function eventNames() {
  const names = new Set(APPROVAL_EVENTS.map((kind) => `axis.approval.${kind}`));
  const literal = /\bevent:\s*"([a-z_]+(?:\.[a-z_]+)+)"/g;
  const helper = /\b(?:outsideEvent|sandboxLeaseEvent)\(\s*"([a-z_]+(?:\.[a-z_]+)+)"/g;
  for (const dir of SOURCES) {
    for (const file of sourceFiles(join(STACK, dir))) {
      const text = readFileSync(file, "utf8");
      for (const m of text.matchAll(literal)) names.add(m[1]);
      for (const m of text.matchAll(helper)) names.add(m[1]);
    }
  }
  return [...names].sort();
}

test("every event the stack writes is named in TELEMETRY_CONTRACT.md", () => {
  const contract = readFileSync(join(STACK, "TELEMETRY_CONTRACT.md"), "utf8");
  const names = eventNames();
  assert.ok(names.includes("axis.toolcall") && names.includes("llm.compaction"), "the scan finds the builders");
  const missing = names.filter((name) => !contract.includes(`\`${name}\``));
  assert.deepEqual(missing, [], `events written but not in the contract: ${missing.join(", ")}`);
});
