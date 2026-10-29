#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe for the delegate tool with the broker as its own process:
// brokerd, a unified gateway with GAS_BROKER_SOCKET and GAS_DELEGATE=on, and a
// scripted subagent harness (shared/testing/fake_subagent.mjs) that runs a
// command through its own gateway. Each call runs under host AXIS with its
// lease's policy, without lease limits (GAS_LEASE_LIMITS=off). Checks:
//   - under a ReadOnly turn a test task gets a ReadOnly subagent, and AXIS
//     refuses its write in its workspace;
//   - under an ExecuteLocal turn its write goes through, in its own workspace
//     and not in the parent's;
//   - revoking the delegating turn stops a subagent that is still working;
//   - the subagent's lease and own turn hang off the turn, end revoked, and
//     no gateway opens a ledger.
//
//   source platforms/halo/env.sh          (AXIS with workspace_read_only)
//   node scripts/delegate_halo_probe.mjs      (KEEP=1 keeps the run dir)

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { retireLeaseCone } from "../gateway/tool_plane/broker.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { workspacePath } from "../shared/state_namespace.js";

const BROKERD = fileURLToPath(new URL("../broker/brokerd.mjs", import.meta.url));
const HARNESS = fileURLToPath(new URL("../shared/testing/fake_subagent.mjs", import.meta.url));
const WRITE = "echo written > probe_written.txt && cat probe_written.txt";

let fails = 0;
const check = (ok, what, detail) => {
  if (ok) {
    console.log(`  PASS  ${what}`);
  } else {
    fails += 1;
    console.log(`  FAIL  ${what}${detail ? `: ${detail}` : ""}`);
  }
};

function startBrokerd(env, ready, logPath) {
  const child = spawn(process.execPath, [BROKERD], { env, stdio: ["ignore", "ignore", "pipe"] });
  let log = "";
  child.stderr.on("data", (c) => {
    log += c;
    writeFileSync(logPath, log);
  });
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + 15_000;
    const tick = setInterval(() => {
      if (ready.every((p) => existsSync(p))) {
        clearInterval(tick);
        resolve(child);
      } else if (Date.now() > deadline) {
        clearInterval(tick);
        child.kill("SIGTERM");
        reject(new Error(`brokerd did not start:\n${log.slice(-2000)}`));
      }
    }, 100);
    child.once("exit", (code) => {
      clearInterval(tick);
      reject(new Error(`brokerd exited ${code}:\n${log.slice(-2000)}`));
    });
  });
}

function stop(child) {
  if (!child || child.exitCode !== null) return Promise.resolve();
  return new Promise((done) => {
    child.once("exit", () => done());
    child.kill("SIGTERM");
  });
}

/** The model stand-in the subagent's gateway forwards its turn to. */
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
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

async function main() {
  if (typeof process.getuid !== "function") throw new Error("needs a Unix host");
  const run = mkdtempSync("/tmp/gas-delegate-probe-");
  const broker = {
    ledger: join(run, "ledger.db"),
    gateway: join(run, "b-gw.sock"),
    helper: join(run, "b-helper.sock"),
    proxy: join(run, "b-proxy.sock"),
  };
  let brokerd = null;
  let upstream = null;
  let gw = null;
  let kept = process.env.KEEP === "1";
  try {
    upstream = await startUpstream();
    brokerd = await startBrokerd(
      {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        BROKER_AUDIT_DB: broker.ledger,
        BROKER_GATEWAY_SOCKET: broker.gateway,
        BROKER_HELPER_SOCKET: broker.helper,
        BROKER_PROXY_SOCKET: broker.proxy,
        AXIS_POLICY: policyPathForEnvelope(ENVELOPE.ReadOnly, {}),
      },
      [broker.gateway, broker.helper, broker.proxy],
      join(run, "broker.log"),
    );
    mkdirSync(join(run, "gateway"));
    const env = {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      TMPDIR: "/tmp",
      GAS_BROKER_SOCKET: broker.gateway,
      AUDIT_DB: join(run, "gateway", "audit.db"),
      AXIS_STATE_ROOT: join(run, "state"),
      AXIS_WORKSPACE: run,
      AXIS_SESSION: "probe-parent",
      AXIS_USER: "probe",
      GAS_POLICY_AUTHORITY: "none",
      LEMON_CLASSIFY: "on",
      LEMON_CLASSIFY_MODE: "keyword",
      LEMON_UPSTREAM: `http://127.0.0.1:${upstream.address().port}`,
      LEMON_TRANSLATE_LOCAL: "0",
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GPU_TELEMETRY: "off",
      GAS_LEASE_LIMITS: "off",
      GAS_DELEGATE: "on",
      GAS_DELEGATE_HARNESS: HARNESS,
      GAS_DELEGATE_TIMEOUT_MS: "60000",
      ...(process.env.AXIS_BIN ? { AXIS_BIN: process.env.AXIS_BIN } : {}),
      ...(process.env.AXIS_POLICY_DIR ? { AXIS_POLICY_DIR: process.env.AXIS_POLICY_DIR } : {}),
    };
    console.log(`  axis ${env.AXIS_BIN || "axis (PATH)"}`);
    gw = createUnifiedGateway({ env });
    check(gw.sink.ok(), "the gateway's ledger is the broker process");
    const db = () => new Database(broker.ledger, { readonly: true });
    const lease = (id) => {
      const d = db();
      try {
        return d.prepare("SELECT lease_id, parent_lease_id, envelope, state FROM leases WHERE lease_id = ?").get(id) ?? null;
      } finally {
        d.close();
      }
    };
    const turnOf = async (prompt) => {
      await gw.classifyRequest({ messages: [{ role: "user", content: prompt }] });
      const call = await gw.runTool("echo parent");
      return { turn: gw.identity.turnLeaseId, ran: call.ran };
    };
    const subRun = (out) => {
      try {
        return JSON.parse(out.answer).runs[0];
      } catch {
        return null;
      }
    };

    console.log("\n== 1. A test task delegated from a ReadOnly turn");
    const ro = await turnOf("investigate and read the logs to inspect the bug");
    check(ro.ran && lease(ro.turn)?.envelope === "ReadOnly", "the parent's turn is ReadOnly", JSON.stringify(lease(ro.turn)));
    const roOut = await gw.delegate(`run the tests RUN<<${WRITE}>>`);
    check(roOut.outcome === "answered", "the subagent answers", roOut.text);
    check(
      roOut.envelope === "ReadOnly" && lease(roOut.lease)?.parent_lease_id === ro.turn,
      "its lease is ReadOnly, under the parent's turn",
      JSON.stringify(lease(roOut.lease)),
    );
    const roRun = subRun(roOut);
    check(
      Boolean(roRun) &&
        /\[exit [1-9]\d*\]/.test(roRun.text) &&
        /Permission denied|Read-only file system/i.test(roRun.text) &&
        !/^written$/m.test(roRun.text),
      "AXIS refuses its write in its workspace",
      JSON.stringify(roRun?.text ?? roOut.answer).slice(0, 400) +
        (/\[exit 0\]/.test(roRun?.text ?? "") ? " (this AXIS lets ReadOnly write its workspace: it needs workspace_read_only)" : ""),
    );

    console.log("\n== 2. The same task delegated from an ExecuteLocal turn");
    const ex = await turnOf("run the tests and check the build");
    check(ex.ran && lease(ex.turn)?.envelope === "ExecuteLocal", "the parent's turn is ExecuteLocal", JSON.stringify(lease(ex.turn)));
    const exOut = await gw.delegate(`run the tests RUN<<${WRITE}>>`);
    check(exOut.outcome === "answered" && exOut.envelope === "ExecuteLocal", "the subagent answers as ExecuteLocal", exOut.text);
    const exRun = subRun(exOut);
    check(
      Boolean(exRun) && /^written$/m.test(exRun.text) && /\[exit 0\]/.test(exRun.text),
      "AXIS lets its write through",
      JSON.stringify(exRun?.text ?? "").slice(0, 400),
    );
    const d = db();
    const exOwn = d.prepare("SELECT lease_id FROM leases WHERE parent_lease_id = ?").get(exOut.lease)?.lease_id ?? null;
    d.close();
    check(
      Boolean(exOwn) && existsSync(join(workspacePath(env.AXIS_STATE_ROOT, exOwn), "probe_written.txt")),
      "the file is in the subagent's own workspace",
      exOwn,
    );
    check(
      !existsSync(join(workspacePath(env.AXIS_STATE_ROOT, ex.turn), "probe_written.txt")),
      "and not in the parent's",
    );
    check(
      lease(exOut.lease)?.state === "DRAINING" && lease(exOwn)?.state === "DRAINING" && lease(ex.turn)?.state === "ACTIVE",
      "the subagent's leases are revoked when it ends; the parent's turn is not",
    );

    console.log("\n== 3. Revoking the delegating turn while the subagent works");
    const pending = gw.delegate("run the tests WAIT");
    const deadline = Date.now() + 20_000;
    let started = null;
    while (!started && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 100));
      const dd = db();
      started = dd.prepare("SELECT data FROM events WHERE event = 'axis.subagent.start' ORDER BY id DESC LIMIT 1").get();
      dd.close();
      if (started && JSON.parse(started.data).subagent.parent_lease_id !== ex.turn) started = null;
    }
    retireLeaseCone(gw.sink, ex.turn);
    const revokedOut = await pending;
    check(revokedOut.outcome === "revoked", "the subagent is stopped when its turn is revoked", revokedOut.text);

    console.log("\n== 4. The ledger");
    check(!existsSync(env.AUDIT_DB), "the gateways never opened a ledger of their own");
    const dl = db();
    const events = dl.prepare("SELECT event, COUNT(*) AS n FROM events WHERE event LIKE 'axis.subagent.%' GROUP BY event").all();
    const tree = dl.prepare("SELECT lease_id, parent_lease_id, envelope, state FROM leases ORDER BY rowid").all();
    dl.close();
    const count = Object.fromEntries(events.map((e) => [e.event, e.n]));
    check(count["axis.subagent.start"] === 3 && count["axis.subagent.end"] === 3, "three subagents started and ended", JSON.stringify(count));
    const names = new Map([
      [ro.turn, "parent turn 1"],
      [roOut.lease, "readonly subagent"],
      [ex.turn, "parent turn 2"],
      [exOut.lease, "execlocal subagent"],
      [revokedOut.lease, "revoked subagent"],
    ]);
    const subagents = new Set([roOut.lease, exOut.lease, revokedOut.lease]);
    console.log("\n  lease tree (broker ledger):");
    const print = (row, depth) => {
      const kind = subagents.has(row.parent_lease_id) ? "its own turn" : "catalog child";
      const label = `${"  ".repeat(depth)}${row.parent_lease_id ? names.get(row.lease_id) ?? kind : "work-root"}`;
      console.log(`    ${label.padEnd(26)} ${row.lease_id}  ${String(row.envelope ?? "-").padEnd(12)} ${row.state}`);
      for (const child of tree.filter((r) => r.parent_lease_id === row.lease_id)) print(child, depth + 1);
    };
    for (const root of tree.filter((r) => !r.parent_lease_id)) print(root, 0);
  } catch (e) {
    fails += 1;
    kept = true;
    console.log(`  FAIL  ${e.message}`);
  } finally {
    if (gw) await gw.close().catch(() => {});
    upstream?.close();
    await stop(brokerd);
    if (fails === 0 && !kept) rmSync(run, { recursive: true, force: true });
    else console.log(`\n  logs and ledger kept in ${run}`);
  }
}

await main().catch((e) => {
  fails += 1;
  console.log(`  FAIL  ${e.message}`);
});
console.log(fails === 0 ? "\ndelegate probe: all checks passed" : `\ndelegate probe: ${fails} check(s) failed`);
process.exit(fails === 0 ? 0 : 1);
