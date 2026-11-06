#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe for model auth with the broker as its own process: brokerd, a
// parent unified gateway with GATEWAY_MODEL_AUTH=token on GAS_BROKER_SOCKET, a
// subagent spawned under the parent's turn with spawn_subagent_session.sh from
// an env that holds the parent's token, the subagent's own unified gateway on
// the env the script hands it, and a stand-in upstream that records what
// reaches it. Each tool call runs under host AXIS with its lease's policy. Checks:
//   - the script hands the subagent a token of its own, and no copy of the
//     parent's;
//   - a bare HEAD /, Claude Code's reachability check, needs no token and
//     reaches no upstream;
//   - a model call to the parent without its token, or with the subagent's, is
//     refused before classification: the parent's turn, its lease and the
//     subagent's lease stay, and axis.model_auth_denied is in the ledger, at
//     the turn it was refused in even when written later;
//   - the parent's next tool call still runs under its own turn;
//   - the subagent's session needs its own token, and with it its turn starts;
//   - the parent's own token moves its turn, and axis.turn_end names the
//     ended turn and every lease the revoke reached, the subagent's included;
//   - no token reaches the upstream, and no gateway opens a ledger.
//
//   source platforms/halo/env.sh
//   node scripts/model_auth_halo_probe.mjs      (KEEP=1 keeps the run dir)

import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { credentialDigest } from "../gateway/model_auth.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";

const BROKERD = fileURLToPath(new URL("../broker/brokerd.mjs", import.meta.url));
const SPAWN = fileURLToPath(new URL("./spawn_subagent_session.sh", import.meta.url));
const INVESTIGATE = "investigate and read the logs to inspect the bug";
const TEST = "run the tests and check the build";
const PARENT_TOKEN = `parent-${process.pid}-${Date.now()}`;
// The subagent's, as spawn_subagent_session.sh mints it.
let SUB_TOKEN = "";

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
    // close, not exit: by then its stderr, which says why, has all arrived.
    child.once("close", (code) => {
      clearInterval(tick);
      reject(new Error(`brokerd exited ${code}:\n${log.slice(-2000)}`));
    });
  });
}

/** spawn_subagent_session.sh with `env`; the sub-session prints the env it was handed. */
function spawnSubagent(env) {
  const print = "process.stdout.write(JSON.stringify(process.env))";
  return new Promise((resolve) => {
    const child = spawn("bash", [SPAWN, "--", process.execPath, "-e", print], { env, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    child.stdout.on("data", (c) => (out += c));
    child.stderr.on("data", (c) => (err += c));
    child.once("exit", (code) => {
      let handed = null;
      try {
        handed = JSON.parse(out);
      } catch {
        handed = null;
      }
      resolve({ code, handed, stderr: err.trim() });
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

/** An Anthropic-shaped upstream that records the headers that reach it. */
async function fakeUpstream() {
  const seen = [];
  const srv = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      seen.push({ ...req.headers });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        id: "msg_probe", type: "message", role: "assistant", model: "probe",
        content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn", usage: { input_tokens: 3, output_tokens: 1 },
      }));
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return { srv, seen, url: `http://127.0.0.1:${srv.address().port}` };
}

async function modelCall(port, content, token = null) {
  const res = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify({ model: "probe", max_tokens: 8, messages: [{ role: "user", content }] }),
  });
  await res.text();
  return res.status;
}

async function main() {
  if (typeof process.getuid !== "function") throw new Error("needs a Unix host");
  const run = mkdtempSync("/tmp/gas-model-auth-probe-");
  const broker = {
    ledger: join(run, "ledger.db"),
    gateway: join(run, "b-gw.sock"),
    helper: join(run, "b-helper.sock"),
    proxy: join(run, "b-proxy.sock"),
  };
  let brokerd = null;
  const gateways = [];
  const closeAll = async () => {
    for (const gw of gateways.reverse()) {
      await gw.close().catch(() => {});
      await new Promise((r) => gw.httpServer.close(() => r()));
    }
    gateways.length = 0;
  };
  let upstream = null;
  let kept = process.env.KEEP === "1";
  try {
    brokerd = await startBrokerd(
      {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        GAS_LAYOUT: "user",
        BROKER_AUDIT_DB: broker.ledger,
        BROKER_GATEWAY_SOCKET: broker.gateway,
        BROKER_HELPER_SOCKET: broker.helper,
        BROKER_PROXY_SOCKET: broker.proxy,
        AXIS_POLICY: policyPathForEnvelope(ENVELOPE.ReadOnly, {}),
      },
      [broker.gateway, broker.helper, broker.proxy],
      join(run, "broker.log"),
    );
    upstream = await fakeUpstream();
    const common = {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      TMPDIR: "/tmp",
      GAS_BROKER_SOCKET: broker.gateway,
      AXIS_USER: "probe",
      AXIS_WORKSPACE: run,
      GAS_POLICY_ENGINES: "none",
      LEMON_CLASSIFY: "on",
      LEMON_CLASSIFY_MODE: "keyword",
      LEMON_UPSTREAM: upstream.url,
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GPU_TELEMETRY: "off",
      ...(process.env.AXIS_BIN ? { AXIS_BIN: process.env.AXIS_BIN } : {}),
      ...(process.env.AXIS_POLICY_DIR ? { AXIS_POLICY_DIR: process.env.AXIS_POLICY_DIR } : {}),
    };
    const open = async (name, extra) => {
      mkdirSync(join(run, name), { recursive: true });
      const env = { ...common, AUDIT_DB: join(run, name, "audit.db"), AXIS_STATE_ROOT: join(run, name, "state"), ...extra };
      const gw = createUnifiedGateway({ env });
      gateways.push(gw);
      await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
      return { gw, port: gw.httpServer.address().port };
    };
    const db = () => new Database(broker.ledger, { readonly: true });
    const lease = (id) => {
      const d = db();
      try {
        return d.prepare("SELECT lease_id, parent_lease_id, envelope, state FROM leases WHERE lease_id = ?").get(id) ?? null;
      } finally {
        d.close();
      }
    };
    const events = (event, session) => {
      const d = db();
      try {
        return d.prepare("SELECT data FROM events WHERE event = ? AND session = ? ORDER BY id").all(event, session)
          .map((r) => JSON.parse(r.data));
      } finally {
        d.close();
      }
    };
    console.log(`  axis ${common.AXIS_BIN || "axis (PATH)"}`);

    console.log("\n== 1. The parent's turn, with its token");
    const parent = await open("parent", { AXIS_SESSION: "probe-parent", GATEWAY_MODEL_AUTH: "token", GATEWAY_MCP_TOKEN: PARENT_TOKEN });
    check(parent.gw.sink.ok(), "the parent gateway's ledger is the broker process");
    check((await modelCall(parent.port, INVESTIGATE, PARENT_TOKEN)) === 200, "a model call with the parent's token is served");
    const turn = parent.gw.identity.turnLeaseId;
    check(lease(turn)?.envelope === "ReadOnly", "it starts the parent's ReadOnly turn", JSON.stringify(lease(turn)));
    const first = await parent.gw.runTool("echo parent-1");
    check(first.ran === true && first.event?.lease_id === turn, "the parent's tool call runs under that turn", `ran=${first.ran} lease=${first.event?.lease_id}`);

    console.log("\n== 2. A subagent under that turn, spawned with spawn_subagent_session.sh, on its own gateway");
    // The parent's harness holds the parent's token, as GAS hands it out.
    const spawned = await spawnSubagent({
      ...common,
      AUDIT_DB: join(run, "subagent", "audit.db"),
      AXIS_PARENT_LEASE_ID: turn,
      AXIS_ENVELOPE: "ReadOnly",
      AXIS_SESSION: "probe-parent",
      GATEWAY_MCP_TOKEN: PARENT_TOKEN,
      ANTHROPIC_AUTH_TOKEN: PARENT_TOKEN,
    });
    const handed = spawned.handed ?? {};
    const subLease = handed.AXIS_LEASE_ID;
    SUB_TOKEN = handed.GATEWAY_MCP_TOKEN ?? "";
    check(spawned.code === 0 && lease(subLease)?.parent_lease_id === turn,
      "spawn_subagent_session.sh has the broker mint the subagent's lease under the parent's turn", spawned.stderr);
    check(SUB_TOKEN !== "" && SUB_TOKEN !== PARENT_TOKEN && handed.ANTHROPIC_AUTH_TOKEN === SUB_TOKEN,
      "it hands the subagent a token of its own, as GATEWAY_MCP_TOKEN and ANTHROPIC_AUTH_TOKEN");
    check(!Object.values(handed).some((v) => String(v).includes(PARENT_TOKEN)), "and no copy of the parent's");
    const sub = await open("subagent", { ...handed, AXIS_SESSION: "probe-subagent" });
    check(sub.gw.cfg.modelAuth === "token", "the subagent's session needs its token without GATEWAY_MODEL_AUTH");

    console.log("\n== 3. Model calls to the parent without the parent's token");
    const reached = upstream.seen.length;
    const head = await fetch(`http://127.0.0.1:${parent.port}/`, { method: "HEAD" });
    check(head.status === 200, "a bare HEAD / (Claude Code's reachability check) is answered without a token", `status ${head.status}`);
    const none = await modelCall(parent.port, TEST);
    const wrong = await modelCall(parent.port, TEST, SUB_TOKEN);
    check(none === 401 && wrong === 401, "no token and the subagent's token are both refused (401)", `none=${none} subagent=${wrong}`);
    check(upstream.seen.length === reached, "none of the three reached the upstream", `${upstream.seen.length - reached} did`);
    check(parent.gw.identity.turnLeaseId === turn, "the parent's turn did not move", parent.gw.identity.turnLeaseId);
    check(lease(turn)?.state === "ACTIVE" && lease(subLease)?.state === "ACTIVE", "the parent's turn and the subagent's lease stay ACTIVE",
      `${lease(turn)?.state}/${lease(subLease)?.state}`);
    check(events("llm.turn_classified", "probe-parent").length === 1, "no turn was classified from the refused calls");
    const denied = events("axis.model_auth_denied", "probe-parent");
    check(denied.length === 1 && denied[0].model_auth?.reason === "missing" && denied[0].lease_id === turn,
      "the first refusal is in the ledger at once, at the parent's turn", JSON.stringify(denied.map((e) => e.model_auth)));
    const again = await parent.gw.runTool("echo parent-2");
    check(again.ran === true && again.event?.lease_id === turn && again.event?.envelope === "ReadOnly",
      "the parent's next tool call still runs under its own ReadOnly turn", `ran=${again.ran} lease=${again.event?.lease_id} envelope=${again.event?.envelope}`);

    console.log("\n== 4. The subagent's own session");
    check((await modelCall(sub.port, TEST)) === 401, "without its token, its own session refuses it too");
    check((await modelCall(sub.port, TEST, SUB_TOKEN)) === 200, "with its token, its model call is served");
    const subTurn = sub.gw.identity.turnLeaseId;
    check(Boolean(subTurn) && subTurn !== turn, "its turn starts in its own session", JSON.stringify(lease(subTurn)));
    check(parent.gw.identity.turnLeaseId === turn && lease(turn)?.state === "ACTIVE", "the parent's turn is still the same, still ACTIVE");

    console.log("\n== 5. The parent's next turn, with its token");
    check((await modelCall(parent.port, TEST, PARENT_TOKEN)) === 200, "the parent's own token moves its turn");
    const ends = events("axis.turn_end", "probe-parent");
    const end = ends[0]?.turn_end;
    check(ends.length === 1 && end?.lease_id === turn && end?.reason === "next_turn" && ends[0].lease_id === turn,
      "axis.turn_end names the ended turn and its lease", JSON.stringify(end));
    check(Array.isArray(end?.revoked) && end.revoked.includes(turn) && end.revoked.includes(subLease),
      "its revoked list has the turn and the subagent's lease", JSON.stringify(end?.revoked));
    check(lease(subLease)?.state === "DRAINING", "the subagent's lease is revoked", lease(subLease)?.state);

    console.log("\n== 6. Upstream and ledger");
    const leaked = upstream.seen.filter((h) =>
      [PARENT_TOKEN, SUB_TOKEN].some((t) => String(h.authorization ?? "").includes(t) || String(h["x-api-key"] ?? "").includes(t)));
    check(leaked.length === 0, `no token reached the upstream (${upstream.seen.length} requests)`, `${leaked.length} carried one`);
    await closeAll();
    const all = events("axis.model_auth_denied", "probe-parent");
    check(all.length === 2 && all[1].model_auth?.reason === "mismatch" && all[1].model_auth?.credential_digest === credentialDigest(SUB_TOKEN),
      "the second refusal is written at close, naming the subagent's token by its digest", JSON.stringify(all.map((e) => e.model_auth)));
    check(all[1]?.lease_id === turn && all[1]?.model_auth?.turn_lease_id === turn,
      "written after the parent's next turn, it still names the turn it was refused in", `${all[1]?.lease_id} / ${all[1]?.model_auth?.turn_lease_id}`);
    const own = ["parent", "subagent"].filter((n) => existsSync(join(run, n, "audit.db")));
    check(own.length === 0, "no gateway opened a ledger of its own", own.join(","));
    const d = db();
    const rows = d.prepare("SELECT session, event, lease_id FROM events WHERE event IN ('llm.turn_classified','llm.request','axis.toolcall','axis.model_auth_denied','axis.turn_end') ORDER BY id").all();
    d.close();
    console.log("\n  ledger (broker):");
    for (const r of rows) console.log(`    ${String(r.session).padEnd(15)} ${r.event.padEnd(23)} ${r.lease_id ?? "-"}`);
  } catch (e) {
    fails += 1;
    kept = true;
    console.log(`  FAIL  ${e.message}`);
  } finally {
    await closeAll();
    upstream?.srv.close();
    await stop(brokerd);
    if (fails === 0 && !kept) rmSync(run, { recursive: true, force: true });
    else console.log(`\n  logs and ledger kept in ${run}`);
  }
}

await main().catch((e) => {
  fails += 1;
  console.log(`  FAIL  ${e.message}`);
});
console.log(fails === 0 ? "\nmodel auth probe: all checks passed" : `\nmodel auth probe: ${fails} check(s) failed`);
process.exit(fails === 0 ? 0 : 1);
