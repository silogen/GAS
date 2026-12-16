// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

// Exercise both commands with a fixed model response. Keep the optional
// classifier offline: none of these cases uses its scores.
function evaluate(t, script, cases, plan = false) {
  const dir = mkdtempSync(join(tmpdir(), "selector-eval-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "cases.json");
  const catalog = "catalog/selector_eval_multi_fine.catalog.json";
  writeFileSync(path, JSON.stringify({ catalog, cases: cases.map(([prompt, expect], id) => ({ id, prompt, expect, kind: "fixture" })) }));
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import { __setLayaLoaderForTests } from "./shared/laya_selector.js";
    __setLayaLoaderForTests(async () => { throw new Error("offline"); });
    globalThis.fetch = async (_, init) => {
      const labels = JSON.parse(init.body).messages[1].content.split("\\n")[1].split(",");
      return Response.json({ choices: [{ message: { content: JSON.stringify({ labels }) } }] });
    };
    process.argv[2] = ${JSON.stringify(script === "laya_eval" ? "llm" : "all")};
    await import("./scripts/${script}.mjs");
  `], {
    cwd: new URL("../", import.meta.url),
    env: { AXIS_CATALOG: catalog, SELECTOR_EVAL: path, GAS_PLAN_FIRST: plan ? "on" : "off", MULTI_STYLES: "list", MULTI_RULES: "none" },
    encoding: "utf8",
  });
  assert.equal(run.stderr, "");
  assert.doesNotMatch(run.stdout, /errors /);
  return run.stdout;
}

const cases = [
  ["Read,Test", ["Read"]],       // a wider sibling
  ["Read,Docs", ["Read"]],       // ReadOnly with web egress
  ["Test,Edit", ["Test"]],       // same envelope, additional project writes
  ["Read,Publish", ["Read"]],    // held unasked; no effective extra grant
];

test("the single-selector evaluator scores effective siblings and excludes unasked holds", (t) => {
  assert.match(evaluate(t, "laya_eval", cases), /exact 1\/4 .*wider 3 auto 3/);
});

test("the multi-selector evaluator counts ReadOnly egress and applies the plan cap before scoring", (t) => {
  assert.match(evaluate(t, "selector_multi_eval", cases), /rule=today exact 1\/4 .*extra 3 in 3/);
  const out = evaluate(t, "selector_multi_eval", cases.slice(0, 2), true);
  for (const rule of ["today", "list:none"]) assert.match(out, new RegExp(`rule=${rule} exact 2/2 .*extra 0 in 0`));
});
