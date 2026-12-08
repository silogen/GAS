// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createRequire, registerHooks } from "node:module";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { threadId } from "node:worker_threads";

const read = (path) => JSON.parse(readFileSync(path, "utf8"));
const write = (path, value) => writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
const run = process.env.GAS_PLATFORMS_COVERAGE_RUN;

if (run) {
  const files = read(join(run, "inventory.json"));
  registerHooks({
    load(url, context, next) {
      const result = next(url, context);
      if (!url.startsWith("file:") || !["module", "commonjs"].includes(result.format)) return result;
      const source = files[fileURLToPath(url)]?.instrumented;
      return source === undefined ? result : { ...result, source };
    },
  });
  process.on("exit", () => {
    const coverage = globalThis.__gasPlatformsCoverage;
    if (coverage) write(join(run, `${process.pid}-${threadId}.json`), coverage);
  });
} else {
  measure();
}

function measure() {
  const [tools, checkout = fileURLToPath(new URL("../../", import.meta.url))] = process.argv.slice(2);
  if (!tools) throw new Error("usage: node tests/coverage/measure-platforms.mjs ISTANBUL_INSTALL_DIR [CHECKOUT]");
  const require = createRequire(join(resolve(tools), "package.json"));
  const { createInstrumenter } = require("istanbul-lib-instrument");
  const stack = resolve(checkout, "stack");
  const source = join(stack, "platforms");
  const files = {};
  const ignoredDirs = new Set(["test", "tests", "testing", "fixtures", "node_modules"]);
  for (const entry of readdirSync(source, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || !/\.[cm]?js$/.test(entry.name) || /\.test\./.test(entry.name)) continue;
    const path = join(entry.parentPath, entry.name);
    if (relative(source, path).split(/[\\/]/).some((part) => ignoredDirs.has(part))) continue;
    const instrumenter = createInstrumenter({
      coverageVariable: "__gasPlatformsCoverage", coverageGlobalScope: "globalThis", coverageGlobalScopeFunc: false,
    });
    const instrumented = instrumenter.instrumentSync(readFileSync(path, "utf8"), path);
    // Implicit branches can have undefined locations; compare both maps in their JSON form.
    const counts = JSON.parse(JSON.stringify(instrumenter.lastFileCoverage()));
    files[path] = { instrumented, counts };
  }
  if (!Object.keys(files).length) throw new Error("no platforms source files found");

  const artifacts = resolve(checkout, "artifacts");
  mkdirSync(artifacts, { recursive: true });
  const out = mkdtempSync(join(artifacts, "platforms-coverage-"));
  write(join(out, "inventory.json"), files);
  const test = spawnSync(process.execPath, ["--test", "--test-timeout=60000", "platforms/**/*.test.js"], {
    cwd: stack,
    env: { ...process.env, GAS_PLATFORMS_COVERAGE_RUN: out, NODE_OPTIONS: `--import=${import.meta.url}` },
    stdio: "inherit",
  });
  if (test.error) throw test.error;
  const snapshots = readdirSync(out).filter((name) => /^\d+-\d+\.json$/.test(name));
  if (!snapshots.length) throw new Error(`no test coverage captured in ${out}`);

  for (const snapshot of snapshots) {
    for (const [path, measured] of Object.entries(read(join(out, snapshot)))) {
      const { counts } = files[path];
      assert.deepEqual(measured.statementMap, counts.statementMap, `statement map changed for ${path}`);
      assert.deepEqual(measured.branchMap, counts.branchMap, `branch map changed for ${path}`);
      for (const [id, hit] of Object.entries(measured.s)) counts.s[id] += hit;
      for (const [id, hits] of Object.entries(measured.b)) {
        hits.forEach((hit, index) => { counts.b[id][index] += hit; });
      }
    }
  }
  const lines = [0, 0];
  const branches = [0, 0];
  const byFile = {};
  const pair = (hits) => [hits.filter((hit) => hit > 0).length, hits.length];
  for (const [path, { counts }] of Object.entries(files)) {
    const perLine = new Map();
    for (const [id, hit] of Object.entries(counts.s)) {
      const { line } = counts.statementMap[id].start;
      perLine.set(line, Math.max(perLine.get(line) ?? 0, hit));
    }
    const l = pair([...perLine.values()]);
    const b = pair(Object.values(counts.b).flat());
    byFile[relative(stack, path)] = { lines: l, branches: b };
    for (const i of [0, 1]) {
      lines[i] += l[i];
      branches[i] += b[i];
    }
  }
  const hit = lines[0] + branches[0];
  const total = lines[1] + branches[1];
  if (!total) throw new Error("no executable lines or branch outcomes");
  const combinedPercent = 100 * hit / total;
  const report = join(out, "coverage.json");
  write(report, { lines, branches, combinedPercent, testExitCode: test.status, testSignal: test.signal, files: byFile });
  console.log(`\nplatforms: ${combinedPercent.toFixed(1)}% (${hit}/${total})\nReport: ${report}`);
  process.exitCode = test.status ?? 1;
}
