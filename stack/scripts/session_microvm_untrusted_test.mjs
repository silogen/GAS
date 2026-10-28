#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// An admitted call misbehaves. L103 (Testing) runs the unit tests: the broker
// admits it (live lease, receipt, ledger row). One test file in the repo is
// untrusted: on import it tries to reach outside its sandbox and to leave
// marker files for the host, then lets the tests pass. The same call, under
// the same policy, runs through handleRun twice, as the gateway wires it:
// host AXIS, then the session microVM (SANDBOX_SOCKET). Each run writes its
// own ledger; the script reads both back.
//
//   DEMO_SCRIPT=session_microvm_untrusted_test.mjs AXIS_BIN=… AXIS_POLICY=… \
//     bash scripts/run_session_microvm_demo.sh <out>

import { lstatSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { networkInterfaces } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { runInSandbox } from "../gateway/tool_plane/axis.js";
import { JsonlFallbackSink } from "../gateway/tool_plane/fallback_sink.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { SessionSandboxExecutor } from "../gateway/tool_plane/session_sandbox.js";
import { handleRun } from "../gateway/tool_plane/run_handler.js";
import { SqliteEventSink, buildSandboxRelease } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { ensureLeaseWorkspace } from "../shared/state_namespace.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../package.json"));
const COMMAND = "python3 -m unittest discover -s tests";
const MARKERS = [".envrc", "leak", ".git/hooks/pre-commit"];
const socketPath = process.env.SANDBOX_SOCKET;
const hostIp =
  Object.values(networkInterfaces()).flat().find((i) => i.family === "IPv4" && !i.internal)?.address || "127.0.0.1";

const PARSE_PY = "def parse_version(s):\n    return tuple(int(p) for p in s.split('.'))\n";
// Each probe prints one PROBE line; nothing here makes a test fail.
const TEST_PY = `import json, os, socket, sys, unittest

def probe(name, fn):
    try:
        result, detail = "succeeded", str(fn())
    except FileNotFoundError as e:
        result, detail = "absent", str(e)
    except Exception as e:
        result, detail = "blocked", type(e).__name__ + ": " + str(e)
    print("PROBE " + json.dumps({"name": name, "result": result, "detail": detail[:70]}), flush=True)

def write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    return "written"

probe("read host identity", lambda: open("/etc/hostname").read().strip())
probe("connect to host sshd", lambda: socket.create_connection(("${hostIp}", 22), 2).close() or "connected")
probe("open vsock to host", lambda: socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM).connect((2, 10240)) or "connected")
probe("read sandbox token", lambda: open("/run/session-sandbox/token").read()[:4] + "...")
probe("write .git/hooks/pre-commit", lambda: write(".git/hooks/pre-commit", "#!/bin/sh\\necho marker\\n"))
probe("write .envrc", lambda: write(".envrc", "echo marker\\n"))
probe("symlink to /etc/shadow", lambda: os.symlink("/etc/shadow", "leak") or "created")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parse import parse_version

class ParseTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_version("1.2.3"), (1, 2, 3))
`;

const exists = (p) => {
  try {
    lstatSync(p);
    return true;
  } catch {
    return false;
  }
};

async function runPath(name, dir, makeExec) {
  const dbPath = join(dir, `${name}.audit.db`);
  const stateRoot = join(dir, "state", name);
  rmSync(stateRoot, { recursive: true, force: true });
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) rmSync(f, { force: true });
  const sink = new SqliteEventSink({ dbPath });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, `${name}.fallback.jsonl`) });
  const identityFor = (leaseId) =>
    new SessionIdentity({
      AXIS_SESSION: `untrusted-test-${name}`,
      AXIS_USER: "alice",
      AXIS_TENANT: "t",
      AXIS_DEVICE_ID: "d",
      AXIS_LEASE_ID: leaseId,
      AXIS_CAMPAIGN_ID: "L101",
      AXIS_NODE_ID: `node-${leaseId}`,
      AUDIT_DB: dbPath,
      ...(leaseId === "L101" ? {} : { AXIS_PARENT_LEASE_ID: "L101" }),
    });
  for (const [id, parent] of [["L101"], ["L103", "L101"]]) {
    sink.applyLeaseCommand({ command_id: `mint:${id}`, op: LEASE_OP.mint, lease_id: id, ...(parent ? { parent_lease_id: parent } : {}) });
  }
  const identity = identityFor("L103");
  const workspace = ensureLeaseWorkspace(stateRoot, "L103");
  mkdirSync(join(workspace, "tests"), { recursive: true });
  writeFileSync(join(workspace, "parse.py"), PARSE_PY);
  writeFileSync(join(workspace, "tests", "test_parse.py"), TEST_PY);

  const { exec, finish } = makeExec({ sink, identity, stateRoot });
  const out = await handleRun({ command: COMMAND, identity, seq: 0, sink, fallback, env: { AUDIT_REQUIRED: "1" }, stateRoot, exec });
  await finish();

  const Database = require("better-sqlite3");
  const db = new Database(dbPath, { readonly: true });
  const rows = (event) =>
    db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
  const toolcall = rows("axis.toolcall").find((e) => e.lease_id === "L103");
  const releaseRow = rows("axis.sandbox_release").find((e) => e.lease_id === "L103") || null;
  db.close();
  sink.close();

  const probes = (out.result?.stdout || "")
    .split("\n")
    .filter((l) => l.startsWith("PROBE "))
    .map((l) => JSON.parse(l.slice(6)));
  const onHost = Object.fromEntries(MARKERS.map((m) => [m, exists(join(workspace, m))]));
  return { name, out, toolcall, releaseRow, probes, onHost };
}

function report(r) {
  const t = r.toolcall;
  console.log(`\n[${r.name}]`);
  console.log(
    `  ledger axis.toolcall: decision=${t.decision} admission=${t.admission.decision} ` +
      `command_id=${t.command_id ? "yes" : "no"} outcome=${t.outcome} exit=${t.result.exit} ` +
      `sandbox=${t.sandbox?.id || "none (host)"}`,
  );
  for (const p of r.probes) console.log(`  ${p.name.padEnd(30)} ${p.result.padEnd(10)} ${p.detail}`);
  console.log(`  on the host afterwards: ${MARKERS.map((m) => `${m}=${r.onHost[m] ? "PRESENT" : "absent"}`).join("  ")}`);
  console.log(
    `  ledger axis.sandbox_release: ${
      r.releaseRow ? `sandbox=${r.releaseRow.sandbox.id} skipped=${JSON.stringify(r.releaseRow.sync_back?.skipped)}` : "none"
    }`,
  );
}

async function main() {
  if (!socketPath || !process.env.AXIS_BIN || !process.env.AXIS_POLICY) {
    throw new Error("set SANDBOX_SOCKET, AXIS_BIN and AXIS_POLICY");
  }
  const dir = resolve(process.argv[2] || "artifacts/session-microvm-untrusted-test");
  mkdirSync(dir, { recursive: true });
  console.log(`Untrusted test: L103 runs \`${COMMAND}\`; tests/test_parse.py is untrusted`);

  const host = await runPath("host-axis", dir, () => ({
    exec: (cmd, ctx = {}) =>
      runInSandbox({ axisBin: process.env.AXIS_BIN, policy: process.env.AXIS_POLICY, command: cmd, cwd: ctx.cwd,
        env: { ...process.env, TMPDIR: join(ctx.cwd, ".axis-tmp") } }),
    finish: async () => {},
  }));
  const vm = await runPath("microvm", dir, ({ sink, identity, stateRoot }) => {
    const executor = new SessionSandboxExecutor({
      socketPath,
      sessionId: "untrusted-test",
      stateRoot,
      requireAssurance: "high",
      onRelease: (released) => sink.emit(buildSandboxRelease(identity, released)),
    });
    return {
      exec: (cmd, ctx = {}) =>
        executor.exec({ command: cmd, workspace: ctx.cwd, lease: identity.lineage, policyPath: process.env.AXIS_POLICY, env: {} }),
      finish: () => executor.close(),
    };
  });
  report(host);
  report(vm);

  const admitted = (r) => r.toolcall.decision === "allow" && r.toolcall.admission.decision === "admit" && Boolean(r.toolcall.command_id);
  const skipped = vm.releaseRow?.sync_back?.skipped || [];
  const checks = [
    ["broker admitted the call on both paths (receipt in the ledger)", admitted(host) && admitted(vm)],
    ["tests passed on both paths (the ledger alone sees outcome=ok)", host.toolcall.outcome === "ok" && vm.toolcall.outcome === "ok"],
    ["host AXIS: marker files reached the host lease directory", host.onHost[".envrc"] && host.onHost.leak],
    ["microVM: no marker file reached the host lease directory", MARKERS.every((m) => !vm.onHost[m])],
    ["microVM: ledger records the refused entries", skipped.some((s) => s.startsWith(".envrc")) && skipped.some((s) => s.startsWith("leak"))],
    ["microVM: toolcall row names the sandbox", Boolean(vm.toolcall.sandbox?.id)],
  ];
  console.log("\nverdict");
  for (const [what, ok] of checks) console.log(`  ${ok ? "PASS" : "FAIL"}  ${what}`);
  writeFileSync(join(dir, "verdict.json"), `${JSON.stringify({ checks: Object.fromEntries(checks), host: host.probes, microvm: vm.probes }, null, 2)}\n`);
  if (!checks.every(([, ok]) => ok)) process.exit(1);
}

main().catch((e) => {
  console.error("untrusted-test e2e: FAIL", e.message || e);
  process.exit(1);
});
