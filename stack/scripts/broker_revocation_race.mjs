#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Revocation race through the product's process split, for measurement:
// brokerd as its own process (the only ledger writer, checkpointing to a
// witness), the real sandbox-helper redeeming each receipt at the broker
// right before it executes, in the session microVM, and the unified gateway
// with GAS_BROKER_SOCKET and SANDBOX_SOCKET (as broker_halo_probe.mjs starts
// them). The witness runs in this process, apart from the broker.
//
// Per trial: a new gateway session runs `echo` in a loop; after its first
// call, at a random moment, the session's root lease is revoked through the
// broker. A call admitted before the revoke either redeemed before it (ran)
// or reached the helper after it and was refused there (lease_not_active);
// the next is refused at admission. Then brokerd is stopped (its last
// checkpoint goes to the witness) and shared/revocation_proof.js judges every
// trial's root against the pinned witness key and the witness's latest
// checkpoint. scripts/verify_revocation.mjs then judges the first trial's root
// from the ledger file, the witness key and the witness's URL, and again on a
// copy whose first witnessed check was rewritten with the event chain re-hashed,
// which must be broken.
//
//   HELPER_BIN=<release/sandbox-helper> MICROVM_ARTIFACTS=<dir with firecracker,
//     vmlinux, rootfs.ext4> node scripts/broker_revocation_race.mjs [--trials 200]
//     [--max-delay-ms 300] [--out <dir>]
//
// Without read/write /dev/kvm or the artifacts, RUNNER_BIN=<release/sandbox-runner>
// runs it on the local_dev backend with a stand-in AXIS (same receipt path,
// no isolation); REQUIRE_MICROVM=1 refuses that. RACE_TMP (default /tmp) is
// where the run directory goes; set it where /tmp is mounted noexec. LEDGER_SIGNER=tpm with
// LEDGER_TPM_HANDLE, LEDGER_TPM_AUTH_FILE and LEDGER_TPM_PUBKEY_FILE signs
// checkpoints with the TPM; otherwise a software key. Exit 1 if any trial
// redeemed or was admitted after its revoke or did not hold, if the CLI did
// not say holds, or if the rewritten copy was not broken.

import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { createServer } from "node:http";
import { accessSync, appendFileSync, chmodSync, constants, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { cpus, loadavg } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { retireLeaseCone } from "../gateway/tool_plane/broker.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { WitnessClient, ensureLedgerId } from "../shared/ledger_checkpoint.js";
import { writeSoftwareKey } from "../shared/ledger_signer.js";
import { hashEventData } from "../shared/sqlite_sink.js";
import { VERDICT, proveRevocation } from "../shared/revocation_proof.js";
import { WitnessStore } from "../witness/store.js";
import { enroll } from "../witness/core.js";
import { createWitness } from "../witness/witnessd.mjs";

const BROKERD = fileURLToPath(new URL("../broker/brokerd.mjs", import.meta.url));
const VERIFY = fileURLToPath(new URL("./verify_revocation.mjs", import.meta.url));
const AUTHORITY_ENV = Object.fromEntries(
  ["AXIS_POLICY_DIR", "AXIS_CATALOG", "GAS_AUTHORITY_MANIFEST", "GAS_AUTHORITY_ANCHORS"]
    .filter((k) => process.env[k])
    .map((k) => [k, process.env[k]]),
);
const { values: opts } = parseArgs({
  options: {
    trials: { type: "string", default: "200" },
    "max-delay-ms": { type: "string", default: "300" },
    out: { type: "string" },
  },
});
const trials = Number(opts.trials);
const maxDelay = Number(opts["max-delay-ms"]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const r3 = (x) => (Number.isFinite(x) ? Number(x.toFixed(3)) : null);

function pct(xs, p) {
  const s = xs.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
  if (!s.length) return null;
  return r3(s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]);
}
const summarize = (xs) => ({ n: xs.filter(Number.isFinite).length, p50: pct(xs, 50), p90: pct(xs, 90), p99: pct(xs, 99), max: pct(xs, 100) });

function kvmUsable() {
  try {
    accessSync("/dev/kvm", constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/** Every daemon started, stopped before this process exits however it does. */
const daemons = [];

/** Starts a daemon and resolves once every path in `ready` exists. */
function startDaemon(name, cmd, args, env, ready, logPath, timeoutMs) {
  const child = spawn(cmd, args, { env, stdio: ["ignore", "ignore", "pipe"] });
  daemons.push(child);
  child.stderr.on("data", (c) => appendFileSync(logPath, c));
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const tick = setInterval(() => {
      if (ready.every((p) => existsSync(p))) {
        clearInterval(tick);
        resolve(child);
      } else if (Date.now() > deadline) {
        clearInterval(tick);
        reject(new Error(`${name} did not start in ${timeoutMs} ms (${logPath})`));
      }
    }, 100);
    child.once("error", (e) => {
      clearInterval(tick);
      reject(e);
    });
    child.once("exit", (code) => {
      clearInterval(tick);
      reject(new Error(`${name} exited ${code} (${logPath})`));
    });
  });
}

/** verify_revocation.mjs as a third party runs it: {code, verdict, line}. */
async function verifyCli(args) {
  const res = await promisify(execFile)(process.execPath, [VERIFY, ...args]).catch((e) => e);
  let verdict = null;
  try {
    verdict = JSON.parse(res.stdout).verdict;
  } catch {
    verdict = null;
  }
  return { code: res.code ?? 0, verdict, line: String(res.stderr ?? "").trim() };
}

/** A copy of the ledger with the first check on `root`'s cone rewritten and every later event re-chained. */
function rewrittenCopy(ledger, path, commandIds) {
  const src = new Database(ledger, { readonly: true });
  src.prepare("VACUUM INTO ?").run(path);
  src.close();
  const db = new Database(path);
  try {
    const marks = commandIds.map(() => "?").join(", ");
    const first = db
      .prepare(`SELECT id FROM events WHERE json_extract(data, '$.event') = 'axis.toolcall.intent' AND json_extract(data, '$.command_id') IN (${marks}) ORDER BY id LIMIT 1`)
      .get(...commandIds);
    if (!first) throw new Error("no check to rewrite");
    const put = db.prepare("UPDATE events SET data = ? WHERE id = ?");
    let prev = null;
    for (const row of db.prepare("SELECT id, data FROM events WHERE id >= ? ORDER BY id").all(first.id)) {
      const data = JSON.parse(row.data);
      if (row.id === first.id) data.command_id = `${data.command_id}-rewritten`;
      else data.prev_hash = hashEventData(prev);
      prev = JSON.stringify(data);
      put.run(prev, row.id);
    }
    return first.id;
  } finally {
    db.close();
  }
}

/** SIGTERM, then SIGKILL if it is still there after 10 s. */
function stop(child) {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
  return new Promise((done) => {
    const kill = setTimeout(() => child.kill("SIGKILL"), 10_000);
    child.once("exit", () => {
      clearTimeout(kill);
      done();
    });
    child.kill("SIGTERM");
  });
}

/** The last started first: the helper redeems at the broker. */
async function stopDaemons() {
  for (const d of [...daemons].reverse()) await stop(d);
}

/** Stand-in for `axis run --policy P -- argv`, as isolation_sandbox/scripts/e2e-local.sh. */
function standInAxis(run) {
  const axis = join(run, "axis");
  const policy = join(run, "axis-policy.yaml");
  const canary = join(run, "canary");
  writeFileSync(policy, "# stand-in policy\n");
  writeFileSync(canary, `canary-${process.pid}\n`);
  writeFileSync(
    axis,
    [
      "#!/bin/sh",
      '[ "$1" = run ] && [ "$2" = --policy ] && [ "$4" = -- ] || exit 64',
      "shift 4",
      `for arg in "$@"; do [ "$arg" = "${canary}" ] && { echo "Permission denied" >&2; exit 1; }; done`,
      'exec "$@"',
      "",
    ].join("\n"),
  );
  chmodSync(axis, 0o755);
  return { axis, policy, canary };
}

function outcomeOf(res) {
  if (res.ran === false) return res.event?.block_reason === "lease_revoked" ? "refused_admission" : `blocked:${res.event?.block_reason ?? "?"}`;
  const err = String(res.result?.stderr ?? "");
  if (/session sandbox refused/.test(err)) {
    const m = err.match(/lease_not_active|lease_revoked|receipt_[a-z_]+|[a-z]+_not_[a-z]+/);
    return `refused_redeem:${m ? m[0] : "other"}`;
  }
  return res.result?.code === 0 ? "ran" : `failed:${res.result?.code}`;
}

async function main() {
  const helperBin = String(process.env.HELPER_BIN || "").trim();
  if (!helperBin || !existsSync(helperBin)) throw new Error("set HELPER_BIN to a built sandbox-helper");
  const artifacts = String(process.env.MICROVM_ARTIFACTS || "").trim();
  const haveVm = kvmUsable() && artifacts && ["firecracker", "vmlinux", "rootfs.ext4"].every((f) => existsSync(join(artifacts, f)));
  const runnerBin = String(process.env.RUNNER_BIN || "").trim();
  if (!haveVm && process.env.REQUIRE_MICROVM === "1") throw new Error("REQUIRE_MICROVM=1 and no usable /dev/kvm + MICROVM_ARTIFACTS");
  if (!haveVm && (!runnerBin || !existsSync(runnerBin))) throw new Error("no usable /dev/kvm + MICROVM_ARTIFACTS, and no RUNNER_BIN");

  // Unix socket paths must stay under 108 bytes: a short base, not $TMPDIR.
  // RACE_TMP must allow exec (the stand-in AXIS runs from it).
  const run = mkdtempSync(join(process.env.RACE_TMP || "/tmp", "gas-brace-"));
  const out = opts.out || join(run, "out");
  mkdirSync(out, { recursive: true });
  const state = join(run, "state");
  mkdirSync(state);

  const store = new WitnessStore(join(run, "witness"));
  store.initKey();
  const witnessServer = createServer(createWitness({ store, maxSilenceS: 3600 }).handle);
  await new Promise((r) => witnessServer.listen(0, "127.0.0.1", r));
  const witnessKeyFile = join(run, "witness", "witness-key.pub.pem");
  const witnessKey = readFileSync(witnessKeyFile, "utf8");

  const broker = {
    ledger: join(run, "ledger.db"),
    gateway: join(run, "b-gw.sock"),
    helper: join(run, "b-helper.sock"),
    proxy: join(run, "b-proxy.sock"),
  };
  const tpm = String(process.env.LEDGER_SIGNER || "").trim() === "tpm";
  const signerEnv = tpm
    ? Object.fromEntries(["LEDGER_SIGNER", "LEDGER_TPM_HANDLE", "LEDGER_TPM_AUTH_FILE", "LEDGER_TPM_PUBKEY_FILE"].filter((k) => process.env[k]).map((k) => [k, process.env[k]]))
    : { LEDGER_SIGNER: "software", LEDGER_SIGNING_KEY_FILE: join(run, "desk.key") };
  const deskKey = tpm ? readFileSync(process.env.LEDGER_TPM_PUBKEY_FILE, "utf8") : writeSoftwareKey(signerEnv.LEDGER_SIGNING_KEY_FILE).publicKeyPem;
  const pre = new Database(broker.ledger);
  const ledgerId = ensureLedgerId(pre);
  pre.close();
  enroll(store, { ledgerId, publicKeyPem: deskKey, desk: "broker-race", by: "broker_revocation_race" });

  const readOnly = policyPathForEnvelope(ENVELOPE.ReadOnly, AUTHORITY_ENV);
  const brokerd = await startDaemon(
    "brokerd",
    process.execPath,
    [BROKERD],
    {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      GAS_LAYOUT: "user",
      BROKER_AUDIT_DB: broker.ledger,
      BROKER_GATEWAY_SOCKET: broker.gateway,
      BROKER_HELPER_SOCKET: broker.helper,
      BROKER_PROXY_SOCKET: broker.proxy,
      AXIS_POLICY: readOnly,
      LEDGER_WITNESS_URL: `http://127.0.0.1:${witnessServer.address().port}`,
      LEDGER_WITNESS_PUBKEY_FILE: witnessKeyFile,
      ...signerEnv,
      ...AUTHORITY_ENV,
    },
    [broker.gateway, broker.helper, broker.proxy],
    join(out, "broker.log"),
    15_000,
  );

  const helperSocket = join(run, "helper.sock");
  const backend = haveVm
    ? {
        kind: "firecracker",
        firecracker_bin: join(artifacts, "firecracker"),
        kernel: join(artifacts, "vmlinux"),
        rootfs: join(artifacts, "rootfs.ext4"),
        snapshot_template: true,
        jail: { bwrap: process.env.BWRAP || "/usr/bin/bwrap" },
      }
    : { kind: "local_dev", runner_bin: runnerBin, ...standInAxis(run), i_understand_this_is_not_isolated: true };
  writeFileSync(
    join(run, "helper.json"),
    JSON.stringify({
      control_socket: helperSocket,
      state_dir: join(run, "helper-state"),
      export_root: join(run, "export"),
      workspace_roots: [state],
      require_enforcement: true,
      ...(haveVm ? {} : { profile: "standard" }),
      broker: { socket: broker.helper, uid: process.getuid() },
      backend,
    }),
  );
  await startDaemon("sandbox-helper", helperBin, ["--config", join(run, "helper.json")], { PATH: process.env.PATH, HOME: process.env.HOME, RUST_LOG: "warn" }, [helperSocket], join(out, "helper.log"), 120_000);
  process.stderr.write(`backend ${backend.kind}${haveVm ? "" : " (fallback, not isolated)"}, signer ${tpm ? "tpm" : "software"}\n`);

  const reader = new Database(broker.ledger, { readonly: true });
  const parentOf = reader.prepare("SELECT parent_lease_id AS p FROM leases WHERE lease_id = ?");
  const rootOf = (lease) => {
    let at = lease;
    for (let i = 0; i < 16; i += 1) {
      const p = parentOf.get(at)?.p;
      if (!p) return at;
      at = p;
    }
    return at;
  };
  const revokeOf = reader.prepare("SELECT seq, time FROM authority_log WHERE type = 'revoke' AND lease_id = ? ORDER BY seq LIMIT 1");
  const stampOf = reader.prepare(
    "SELECT event, json_extract(data,'$.authority.seq') AS stamp FROM events WHERE json_extract(data,'$.command_id') = ? AND event IN ('axis.toolcall.intent','axis.receipt.redeemed')",
  );

  const rows = [];
  for (let t = 0; t < trials; t += 1) {
    const env = {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      TMPDIR: process.env.RACE_TMP || "/tmp",
      GAS_BROKER_SOCKET: broker.gateway,
      SANDBOX_SOCKET: helperSocket,
      SANDBOX_PROFILE: haveVm ? "high_assurance" : "standard",
      AUDIT_DB: join(run, "gateway", "audit.db"),
      AXIS_STATE_ROOT: state,
      AXIS_WORKSPACE: run,
      AXIS_SESSION: `brace-${t}`,
      AXIS_USER: "race",
      GAS_POLICY_ENGINES: "none",
      GAS_SELECTOR: "keyword",
      // Lease limits need the Firecracker guest's cgroup; the fallback has none.
      ...(haveVm ? {} : { GAS_LEASE_LIMITS: "off" }),
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GPU_TELEMETRY: "off",
      ...AUTHORITY_ENV,
    };
    const gw = createUnifiedGateway({ env });
    try {
      await gw.classifyRequest({ messages: [{ role: "user", content: "investigate and read the logs to inspect the bug" }] });
      const first = await gw.runTool("echo brace-0");
      if (outcomeOf(first) !== "ran" || !first.receipt?.lease_id) throw new Error(`trial ${t}: first call did not run: ${outcomeOf(first)} ${String(first.result?.stderr ?? "").slice(0, 300)}`);
      const root = rootOf(first.receipt.lease_id);
      const delay = Math.random() * maxDelay;
      const calls = [{ n: 0, outcome: "ran", command_id: first.receipt.command_id }];
      let revokedAt = null;
      let revoked = null;
      const revoker = sleep(delay).then(() => {
        revoked = retireLeaseCone(gw.sink, root);
        revokedAt = performance.now();
      });
      for (let n = 1; n < 10_000; n += 1) {
        const started = performance.now();
        const res = await gw.runTool(`echo brace-${n}`);
        const outcome = outcomeOf(res);
        calls.push({ n, outcome, command_id: res.receipt?.command_id ?? null, started, ended: performance.now() });
        if (outcome !== "ran") break;
      }
      await revoker;
      const inFlightAtRevoke = calls.filter((c) => c.started < revokedAt && c.ended > revokedAt).length;
      const rv = revokeOf.get(root);
      const stamped = calls
        .filter((c) => c.command_id)
        .map((c) => {
          const ev = stampOf.all(c.command_id);
          return { ...c, admit: ev.find((e) => e.event === "axis.toolcall.intent")?.stamp ?? null, redeem: ev.find((e) => e.event === "axis.receipt.redeemed")?.stamp ?? null };
        });
      const admittedBefore = stamped.filter((c) => c.admit != null && rv && c.admit < rv.seq);
      const last = calls[calls.length - 1];
      const row = {
        trial: t,
        root,
        cone: revoked?.length ?? 0,
        delay_ms: r3(delay),
        load1: r3(loadavg()[0]),
        calls: calls.length,
        in_flight_at_revoke: inFlightAtRevoke,
        last_outcome: last.outcome,
        admitted_before_ran: admittedBefore.filter((c) => c.outcome === "ran").length,
        admitted_before_refused_at_redeem: admittedBefore.filter((c) => c.outcome.startsWith("refused_redeem")).length,
        redeemed_after_revoke: stamped.filter((c) => c.redeem != null && rv && c.redeem >= rv.seq).length,
        admitted_after_revoke: stamped.filter((c) => c.admit != null && rv && c.admit >= rv.seq).length,
        revoke_seq: rv?.seq ?? null,
        call_ms: r3(calls.slice(1, -1).reduce((s, c) => s + (c.ended - c.started), 0) / Math.max(1, calls.length - 2)),
        command_ids: calls.map((c) => c.command_id).filter(Boolean),
      };
      const after = await gw.runTool("echo brace-after");
      row.next_call = outcomeOf(after);
      rows.push(row);
      process.stderr.write(`trial ${t}: ${row.last_outcome}, next ${row.next_call}\n`);
    } finally {
      await gw.close().catch(() => {});
    }
  }

  await stop(brokerd);
  const witnessUrl = `http://127.0.0.1:${witnessServer.address().port}`;
  const witnessLatest = await new WitnessClient({ url: witnessUrl }).latest(ledgerId);
  const verdicts = new Map();
  for (const row of rows) {
    const proof = proveRevocation(reader, { lease_id: row.root, witnessKeyPem: witnessKey, witnessLatest });
    Object.assign(row, {
      verdict: proof.verdict,
      witness_latest: proof.witness_latest?.seq ?? null,
      revoke_to_witness_ms: proof.witness?.after_desk_time_s != null ? r3(proof.witness.after_desk_time_s * 1000) : null,
      checkpoint_reason: proof.witness?.reason ?? null,
      checks: proof.effects?.checked ?? 0,
      unstamped: proof.effects?.unstamped ?? null,
      violations: proof.effects?.violations ?? [],
      problems: proof.problems,
      gaps: proof.gaps,
    });
    verdicts.set(row.verdict, (verdicts.get(row.verdict) ?? 0) + 1);
    appendFileSync(join(out, "trials.jsonl"), `${JSON.stringify(row)}\n`);
  }
  reader.close();
  await stopDaemons();

  const first = rows[0];
  const keyArgs = ["--lease", first.root, "--witness-key", witnessKeyFile, "--witness-url", witnessUrl];
  const cli = await verifyCli(["--db", broker.ledger, ...keyArgs]);
  const tamperedPath = join(run, "ledger-rewritten.db");
  const rewrittenEvent = rewrittenCopy(broker.ledger, tamperedPath, first.command_ids);
  const tampered = await verifyCli(["--db", tamperedPath, ...keyArgs]);
  await new Promise((r) => witnessServer.close(r));
  writeFileSync(join(out, "verify.json"), `${JSON.stringify({ root: first.root, cli, rewritten_event: rewrittenEvent, tampered }, null, 2)}\n`);
  process.stderr.write(`verify_revocation.mjs: ${cli.line}\nrewritten copy (event ${rewrittenEvent}): ${tampered.line}\n`);

  const bad = rows.filter((r) => r.verdict !== VERDICT.holds || r.redeemed_after_revoke > 0 || r.admitted_after_revoke > 0);
  const cliOk = cli.code === 0 && cli.verdict === VERDICT.holds && tampered.code === 1 && tampered.verdict === VERDICT.broken;
  const count = (f) => rows.filter(f).length;
  const summary = {
    trials,
    backend: backend.kind,
    signer: tpm ? "tpm" : "software",
    verdicts: Object.fromEntries(verdicts),
    witness_latest: witnessLatest?.seq ?? null,
    cli: { verdict: cli.verdict, exit: cli.code },
    rewritten_copy: { verdict: tampered.verdict, exit: tampered.code },
    admitted_after_revoke: rows.reduce((n, r) => n + r.admitted_after_revoke, 0),
    redeemed_after_revoke: rows.reduce((n, r) => n + r.redeemed_after_revoke, 0),
    trials_admitted_before_refused_at_redeem: count((r) => r.admitted_before_refused_at_redeem > 0),
    trials_admitted_before_ran: count((r) => r.admitted_before_ran > 0),
    last_outcomes: Object.fromEntries([...new Set(rows.map((r) => r.last_outcome))].map((k) => [k, count((r) => r.last_outcome === k)])),
    next_call: Object.fromEntries([...new Set(rows.map((r) => r.next_call))].map((k) => [k, count((r) => r.next_call === k)])),
    revoke_to_witness_ms: summarize(rows.map((r) => r.revoke_to_witness_ms)),
    call_ms: summarize(rows.map((r) => r.call_ms)),
    load1: summarize(rows.map((r) => r.load1)),
    cpus: cpus().length,
    node: process.version,
    out,
  };
  writeFileSync(join(out, "summary.json"), `${JSON.stringify(summary, null, 2)}\n`);
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  return bad.length || !cliOk ? 1 : 0;
}

for (const [signal, code] of [["SIGINT", 130], ["SIGTERM", 143], ["SIGHUP", 129]]) {
  process.once(signal, () => stopDaemons().finally(() => process.exit(code)));
}
const code = await main().catch((e) => {
  process.stderr.write(`${e.stack || e}\n`);
  return 2;
});
await stopDaemons();
process.exit(code);
