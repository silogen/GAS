// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { createHook } from "node:async_hooks";
import cp from "node:child_process";
import { mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { createRequire, registerHooks, syncBuiltinESMExports } from "node:module";
import { basename, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isMainThread, threadId } from "node:worker_threads";

const read = (file) => JSON.parse(readFileSync(file, "utf8"));
const write = (file, value) => writeFileSync(file, JSON.stringify(value));
const run = process.env.GAS_COVERAGE_JS;
const stackGroups = ["gateway", "shared", "broker", "witness", "mcp_launcher", "platforms"];
const client = "isolation_sandbox/client";
const excluded = new Set(Object.keys(read(join(import.meta.dirname, "exclusions.json")).files));

if (run) {
  const paths = read(join(run, "paths.json"));
  registerHooks({
    load(url, context, next) {
      const result = next(url, context);
      const path = url.startsWith("file:") && paths[fileURLToPath(url)];
      return path ? { ...result, source: readFileSync(path, "utf8") } : result;
    },
  });
  const save = () => {
    const data = globalThis.__gasUnitCoverage;
    if (!data) return;
    const file = join(run, `${process.pid}-${threadId}.json`);
    write(`${file}.tmp`, data);
    renameSync(`${file}.tmp`, file);
  };
  process.on("exit", save);
  setInterval(save, 1500).unref();
  // The sync worker can be terminated before the Node exit handler runs.
  if (!isMainThread) createHook({ after: save }).enable();
  // The broker fixture deliberately starts its Node child without our environment.
  for (const name of ["spawn", "spawnSync"]) {
    const original = cp[name];
    cp[name] = function (cmd, args, opts) {
      if (cmd === process.execPath && Array.isArray(args) && args.some((a) => typeof a === "string" && basename(a) === "brokerd.mjs")) {
        const env = { ...(opts?.env ?? process.env), GAS_COVERAGE_JS: run };
        if (!env.NODE_OPTIONS?.includes(import.meta.url)) args = [`--import=${import.meta.url}`, ...args];
        return original.call(this, cmd, args, { ...opts, env });
      }
      return original.apply(this, arguments);
    };
  }
  syncBuiltinESMExports();
} else {
  const [checkout, tools, out] = process.argv.slice(2);
  const require = createRequire(join(resolve(tools), "package.json"));
  const { createInstrumenter } = require("istanbul-lib-instrument");
  const areas = {};
  const stack = join(checkout, "stack");
  const statuses = [
    measure(stackGroups, stack, stackGroups.map((g) => `${g}/**/*.test.js`), join(out, "node-stack")),
    measure([client], join(stack, client), [], join(out, "node-client")),
  ];
  write(join(out, "node.json"), { areas, statuses });

  function measure(groups, cwd, globs, dir) {
    mkdirSync(dir);
    const maps = {}, paths = {}, owners = {};
    for (const group of groups) {
      const root = join(stack, group);
      for (const entry of readdirSync(root, { recursive: true, withFileTypes: true })) {
        const path = join(entry.parentPath, entry.name);
        const name = relative(root, path);
        const testDir = /(^|\/)(test|tests|testing|fixtures|node_modules)\//.test(name);
        const helper = /(?:\.test\.|test_support\.|test_fixtures\.|delegate_testing\.|admission\/(?:fixtures|conformance)\.)/;
        const listed = excluded.has(relative(checkout, path).replaceAll("\\", "/"));
        if (!entry.isFile() || !/\.[cm]?js$/.test(path) || testDir || helper.test(name) || listed) continue;
        const i = createInstrumenter({
          coverageVariable: "__gasUnitCoverage", coverageGlobalScope: "globalThis", coverageGlobalScopeFunc: false,
        });
        const code = i.instrumentSync(readFileSync(path, "utf8"), path);
        paths[path] = join(dir, `${Object.keys(paths).length}.js`);
        writeFileSync(paths[path], code);
        maps[path] = JSON.parse(JSON.stringify(i.lastFileCoverage()));
        owners[path] = group;
      }
      areas[`stack/${group}`] = { lines: [0, 0], branches: [0, 0] };
    }
    write(join(dir, "paths.json"), paths);
    const result = cp.spawnSync(process.execPath, ["--test", "--test-timeout=60000", ...globs], {
      cwd, stdio: "inherit", env: { ...process.env, GAS_COVERAGE_JS: dir, NODE_OPTIONS: `--import=${import.meta.url}` },
    });
    if (result.error) throw result.error;
    const snapshots = readdirSync(dir).filter((name) => /^\d+-\d+\.json$/.test(name));
    assert(snapshots.length, `no Node coverage captured in ${dir}`);
    for (const snapshot of snapshots) {
      for (const [path, data] of Object.entries(read(join(dir, snapshot)))) {
        const m = maps[path];
        assert.deepEqual(data.statementMap, m.statementMap);
        assert.deepEqual(data.branchMap, m.branchMap);
        for (const [id, hit] of Object.entries(data.s)) m.s[id] += hit;
        for (const [id, hits] of Object.entries(data.b)) hits.forEach((hit, n) => { m.b[id][n] += hit; });
      }
    }
    const files = {};
    for (const [path, m] of Object.entries(maps)) {
      const lines = new Map();
      for (const [id, hit] of Object.entries(m.s)) {
        const { line } = m.statementMap[id].start;
        lines.set(line, Math.max(lines.get(line) ?? 0, hit));
      }
      const pair = (hits) => [hits.filter((n) => n > 0).length, hits.length];
      const data = { lines: pair([...lines.values()]), branches: pair(Object.values(m.b).flat()) };
      files[relative(checkout, path)] = data;
      for (const metric of ["lines", "branches"]) data[metric].forEach((n, i) => { areas[`stack/${owners[path]}`][metric][i] += n; });
    }
    write(join(dir, "files.json"), files);
    return { suite: basename(dir), exit: result.status, signal: result.signal };
  }
}
