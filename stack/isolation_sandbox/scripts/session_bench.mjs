#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// End-to-end check + latency bench against a running sandbox-helper.
//
//   node session_bench.mjs --socket <helper.sock> [--n 50] [--workspace <dir>]
//
// --workspace is a scratch tree, as the e2e scripts pass: the run writes into
// it and syncs the sandbox's copy back over it.
//
// Measures what the gateway would pay: sandbox create (boot, once per
// session), per-call exec p50/p95/p99 inside the warm sandbox, export, and
// destroy. Also asserts the security behaviour that must hold on every backend.

import fs from "node:fs";
import path from "node:path";

import { createSessionSandbox, SandboxError } from "../client/isolation_sandbox.js";

const args = Object.fromEntries(
  process.argv
    .slice(2)
    .reduce((pairs, value, i, all) => (i % 2 === 0 ? [...pairs, [value.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
const socketPath = args.socket;
const n = Number(args.n || 50);
if (!socketPath) {
  console.error("usage: session_bench.mjs --socket <helper.sock> [--n 50] [--workspace <dir>]");
  process.exit(2);
}

const pct = (sorted, p) => sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))];
const failures = [];
const check = (name, condition, detail = "") => {
  console.log(`${condition ? "PASS" : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
  if (!condition) failures.push(name);
};

// Editor configs the host has before the sandbox starts; the sandbox rewrites
// them, and sync-back must leave the host's copies as they were. A file the
// workspace already has is the host's copy as it is, never overwritten.
const EDITOR_CONFIG_FIXTURES = {
  ".vscode/settings.json": '{"python.defaultInterpreterPath": "/usr/bin/python3"}\n',
  "proj.code-workspace": '{"folders": [{"path": "."}]}\n',
};
const hostEditorConfigs = {};
// Installed packages the host has before the sandbox starts: the sandbox is
// seeded with them, and what it changes there never comes back.
const HOST_PACKAGE = ["node_modules/dep/index.js", "module.exports = 'host';\n"];
if (args.workspace) {
  const pkg = path.join(args.workspace, HOST_PACKAGE[0]);
  fs.mkdirSync(path.dirname(pkg), { recursive: true });
  fs.writeFileSync(pkg, HOST_PACKAGE[1]);
  for (const [rel, body] of Object.entries(EDITOR_CONFIG_FIXTURES)) {
    const file = path.join(args.workspace, rel);
    if (!fs.existsSync(file)) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, body, { flag: "wx" });
    }
    hostEditorConfigs[rel] = fs.readFileSync(file, "utf8");
  }
}

const t0 = Date.now();
const sandbox = await createSessionSandbox({
  socketPath,
  sessionId: `bench-${process.pid}`,
  lease: { lease_id: "bench-lease", campaign_id: "bench-campaign", lease_epoch: 1 },
  workspaceSource: args.workspace,
});
const createMs = Date.now() - t0;
const run = (spec) => sandbox.exec({ ...spec, leaseId: "bench-lease" });
const info = sandbox.bindInfo();
console.log(`sandbox ${info.sandbox_id} backend=${info.backend} enforcing=${info.enforcing} boot_ms=${info.boot_ms}`);

const hello = await run({ command: "echo hello; pwd", timeoutMs: 10_000 });
check("exec returns output", hello.code === 0 && hello.stdout.startsWith("hello"), JSON.stringify(hello.stdout));
check("result marked as reported by sandbox", hello.reportedBy === "sandbox");

const persisted = await run({ command: "echo state > persisted.txt && cat persisted.txt", timeoutMs: 10_000 });
const again = await run({ command: "cat persisted.txt", timeoutMs: 10_000 });
check("workspace persists across calls", persisted.code === 0 && again.stdout.trim() === "state");

let envRejected = false;
try {
  await run({ command: "true", env: { LD_PRELOAD: "/tmp/x.so" }, timeoutMs: 5_000 });
} catch (e) {
  envRejected = e instanceof SandboxError && e.kind === "invalid_request";
}
check("LD_PRELOAD is refused", envRejected);

const slow = await run({ command: "sleep 30", timeoutMs: 500 });
check("timeout kills the call", slow.timedOut === true);

const alive = await run({ command: "echo still-alive", timeoutMs: 5_000 });
check("sandbox survives a timed-out call", alive.stdout.trim() === "still-alive");

const samples = [];
for (let i = 0; i < n; i += 1) {
  const start = process.hrtime.bigint();
  const r = await run({ command: "echo probe && grep -c . /etc/hostname", timeoutMs: 10_000 });
  samples.push(Number(process.hrtime.bigint() - start) / 1e6);
  if (r.code !== 0) failures.push(`bench call ${i} exit ${r.code}: ${r.stderr}`);
}
samples.sort((a, b) => a - b);

if (args.workspace) {
  // The gateway's per-lease flow: envelopes land in the host inbox/, the
  // workspace goes back to the host, the host inbox/ stays authoritative.
  fs.mkdirSync(path.join(args.workspace, "inbox"), { recursive: true });
  fs.writeFileSync(path.join(args.workspace, "inbox", "env-1.json"), '{"from":"L1"}\n');
  const tImport = Date.now();
  const imported = await sandbox.importPath("inbox");
  const importMs = Date.now() - tImport;
  const seen = await run({ command: "cat inbox/env-1.json && stat -c %U inbox/env-1.json", timeoutMs: 5_000 });
  check("import lands host inbox in the sandbox", imported.files === 1 && seen.stdout.includes('"from":"L1"'), JSON.stringify({ imported, out: seen.stdout, err: seen.stderr }));

  const wrote = await run({ command: "echo built > result.txt && echo forged > inbox/forged.json", timeoutMs: 5_000 });
  const editors = await run({
    command: "echo evil > .vscode/settings.json && echo evil > proj.code-workspace && mkdir .idea && echo evil > .idea/watcherTasks.xml && mkdir nested && echo evil > nested/new.code-workspace",
    timeoutMs: 5_000,
  });
  // An unchecked hash-based .pyc runs on the host in place of mod.py; a lone
  // legacy.pyc imports as `legacy`.
  const bytecode = await run({
    command: "echo 'x = 1' > mod.py && python3 -c \"import py_compile, shutil; p = py_compile.compile('mod.py', invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH); shutil.copy(p, 'legacy.pyc')\"",
    timeoutMs: 10_000,
  });
  const seeded = await run({ command: `cat ${HOST_PACKAGE[0]}`, timeoutMs: 5_000 });
  check("the host's node_modules is seeded into the sandbox", seeded.code === 0 && seeded.stdout.trimEnd() === HOST_PACKAGE[1].trimEnd(), JSON.stringify({ out: seeded.stdout, err: seeded.stderr }));
  const packages = await run({
    command: `echo "module.exports = 'sandbox';" > ${HOST_PACKAGE[0]} && mkdir node_modules/.bin pkg pkg/node_modules pkg/node_modules/x && echo evil > node_modules/.bin/dep && echo evil > pkg/node_modules/x/index.js && echo "module.exports = 1;" > pkg/index.js`,
    timeoutMs: 5_000,
  });
  const tSync = Date.now();
  await sandbox.releaseLease("bench-lease");
  const synced = await sandbox.syncBack({ keep: ["inbox"] });
  const syncMs = Date.now() - tSync;
  const hostHas = (p) => fs.existsSync(path.join(args.workspace, p));
  check(
    "sync_back brings results home but keeps the host inbox",
    wrote.code === 0 && hostHas("result.txt") && hostHas("inbox/env-1.json") && !hostHas("inbox/forged.json") && !hostHas("lost+found"),
    JSON.stringify({ wrote: wrote.code, stderr: wrote.stderr, entries: fs.readdirSync(args.workspace) }),
  );
  const hostRead = (p) => (hostHas(p) ? fs.readFileSync(path.join(args.workspace, p), "utf8") : null);
  check(
    "sync_back keeps the host's editor configs and drops the ones the sandbox wrote",
    editors.code === 0
      && Object.entries(hostEditorConfigs).every(([rel, body]) => hostRead(rel) === body)
      && !hostHas(".idea")
      && !hostHas("nested/new.code-workspace"),
    JSON.stringify({ editors: editors.code, stderr: editors.stderr, skipped: synced?.skipped }),
  );
  check(
    "sync_back brings the source home but never the bytecode the sandbox compiled",
    bytecode.code === 0 && hostRead("mod.py") === "x = 1\n" && !hostHas("__pycache__") && !hostHas("legacy.pyc"),
    JSON.stringify({ bytecode: bytecode.code, stderr: bytecode.stderr, skipped: synced?.skipped }),
  );
  check(
    "sync_back brings the source home but keeps the host's node_modules and none the sandbox changed or made",
    packages.code === 0 && hostRead("pkg/index.js") === "module.exports = 1;\n" && hostRead(HOST_PACKAGE[0]) === HOST_PACKAGE[1]
      && !hostHas("node_modules/.bin") && !hostHas("pkg/node_modules"),
    JSON.stringify({ packages: packages.code, stderr: packages.stderr, host: hostRead(HOST_PACKAGE[0]), skipped: synced?.skipped }),
  );
  console.log(`import_ms=${importMs} sync_back_ms=${syncMs}`);
}

const tExport = Date.now();
// AXIS 0.3.5 refuses coreutils `mkdir -p` and `ln` (EPERM), so plant with
// single-level mkdir and python's symlink().
const planted = await run({
  command: "echo ok > notes.txt && mkdir .git && mkdir .git/hooks && echo evil > .git/hooks/pre-commit && python3 -c \"import os; os.symlink('notes.txt', 'alias'); os.symlink('/etc', 'escape')\"",
  timeoutMs: 5_000,
});
await sandbox.releaseLease("bench-lease");
const exported = await sandbox.exportWorkspace();
const exportMs = Date.now() - tExport;
check(
  "export skips links and git hooks, keeps the rest",
  planted.code === 0
    && exported.files > 0
    && exported.skipped.some((s) => s.includes("hooks"))
    && exported.skipped.some((s) => s.includes("escape"))
    && exported.skipped.some((s) => s.includes("alias")),
  JSON.stringify({ planted: planted.code, stderr: planted.stderr, files: exported.files, skipped: exported.skipped }),
);
console.log(`exported ${exported.files} files to ${exported.path}`);

const tDestroy = Date.now();
await sandbox.close();
const destroyMs = Date.now() - tDestroy;

let gone = false;
try {
  await run({ command: "true" });
} catch {
  gone = true;
}
check("closed sandbox refuses work", gone);

const summary = {
  backend: info.backend,
  enforcing: info.enforcing,
  create_ms: createMs,
  boot_ms: info.boot_ms,
  exec_n: n,
  exec_p50_ms: +pct(samples, 50).toFixed(2),
  exec_p95_ms: +pct(samples, 95).toFixed(2),
  exec_p99_ms: +pct(samples, 99).toFixed(2),
  export_ms: exportMs,
  destroy_ms: destroyMs,
};
console.log(JSON.stringify(summary, null, 2));
if (failures.length) {
  console.error(`FAILED: ${failures.join(", ")}`);
  process.exit(1);
}
