#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe for the broker as its own process: brokerd, the real
// sandbox-helper with a broker in its config, and the unified gateway with
// GAS_BROKER_SOCKET and SANDBOX_SOCKET. A run admitted by the broker is
// redeemed by the helper before it executes in the session microVM; an exec
// with no receipt, a spent one, a policy its lease is not entitled to, a
// lease revoked after admission, or an argv other than the one its receipt is
// bound to (a native Bash call) is refused by the helper, and the gateway
// never opens a ledger.
//
//   HELPER_BIN=<release/sandbox-helper> MICROVM_ARTIFACTS=<dir with firecracker,
//     vmlinux, rootfs.ext4> node scripts/broker_halo_probe.mjs
//
// Without read/write /dev/kvm or the artifacts, RUNNER_BIN=<release/sandbox-runner>
// runs the same checks on the local_dev backend with a stand-in AXIS: the
// receipt path is the same, the sandbox isolates nothing. REQUIRE_MICROVM=1
// refuses that fallback. BWRAP overrides /usr/bin/bwrap for the VMM jail.
// Only on local_dev, GAS_LEASE_LIMITS=off runs the receipt checks without
// requiring write access to the host's root cgroup. No limit coverage then.
// AXIS_POLICY_DIR, AXIS_CATALOG, GAS_AUTHORITY_MANIFEST and GAS_AUTHORITY_ANCHORS,
// when set, go to the broker and the gateway alike: with a manifest, the probe
// also checks that the broker accepted it and stamped its leases with its version.

import { spawn } from "node:child_process";
import { accessSync, chmodSync, constants, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { commitRunAdmit, retireLeaseCone } from "../gateway/tool_plane/broker.js";
import { controlRequest, execArgv, execDigest } from "../isolation_sandbox/client/isolation_sandbox.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { digestFile } from "../shared/policy_digest.js";
import { axisMode, gasProfile } from "../shared/profile_env.js";

const BROKERD = fileURLToPath(new URL("../broker/brokerd.mjs", import.meta.url));
const AUTHORITY_ENV = Object.fromEntries(
  ["AXIS_POLICY_DIR", "AXIS_CATALOG", "GAS_AUTHORITY_MANIFEST", "GAS_AUTHORITY_ANCHORS"]
    .filter((k) => process.env[k])
    .map((k) => [k, process.env[k]]),
);
let fails = 0;
const check = (ok, what, detail) => {
  if (ok) {
    console.log(`  PASS  ${what}`);
  } else {
    fails += 1;
    console.log(`  FAIL  ${what}${detail ? `: ${detail}` : ""}`);
  }
};

function kvmUsable() {
  try {
    accessSync("/dev/kvm", constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/** Starts a daemon and resolves once every path in `ready` exists. */
function startDaemon(name, cmd, args, env, ready, logPath, timeoutMs) {
  const child = spawn(cmd, args, { env, stdio: ["ignore", "ignore", "pipe"] });
  let log = "";
  child.stderr.on("data", (c) => {
    log += c;
    writeFileSync(logPath, log);
  });
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const tick = setInterval(() => {
      if (ready.every((p) => existsSync(p))) {
        clearInterval(tick);
        resolve(child);
      } else if (Date.now() > deadline) {
        clearInterval(tick);
        child.kill("SIGTERM");
        reject(new Error(`${name} did not start in ${timeoutMs} ms:\n${log.slice(-2000)}`));
      }
    }, 100);
    child.once("exit", (code) => {
      clearInterval(tick);
      reject(new Error(`${name} exited ${code}:\n${log.slice(-2000)}`));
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

/** Stand-in for `axis run --policy P -- argv`, as isolation_sandbox/scripts/e2e-local.sh. */
function standInAxis(run, binDir) {
  const axis = join(binDir, "axis");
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

async function main() {
  if (axisMode() !== "per_call") {
    throw new Error("GAS_EXPERIMENTAL_AXIS_MODE: the broker probe supports only per_call");
  }
  const helperBin = String(process.env.HELPER_BIN || "").trim();
  if (!helperBin || !existsSync(helperBin)) throw new Error("set HELPER_BIN to a built sandbox-helper");
  if (typeof process.getuid !== "function") throw new Error("needs a Unix host");
  const artifacts = String(process.env.MICROVM_ARTIFACTS || "").trim();
  const haveVm =
    kvmUsable() && artifacts && ["firecracker", "vmlinux", "rootfs.ext4"].every((f) => existsSync(join(artifacts, f)));
  const runnerBin = String(process.env.RUNNER_BIN || "").trim();
  if (!haveVm && process.env.REQUIRE_MICROVM === "1") {
    throw new Error(`REQUIRE_MICROVM=1: /dev/kvm ${kvmUsable() ? "usable" : "not usable"}, MICROVM_ARTIFACTS=${artifacts || "unset"}`);
  }
  if (!haveVm && (!runnerBin || !existsSync(runnerBin))) {
    throw new Error("no usable /dev/kvm + MICROVM_ARTIFACTS, and no RUNNER_BIN for the local_dev fallback");
  }

  // Unix socket paths must stay under 108 bytes: a short base, not $TMPDIR.
  const run = mkdtempSync("/tmp/gas-broker-probe-");
  // Only the local stand-in needs an executable filesystem; /tmp may be noexec.
  const binDir = haveVm ? null : mkdtempSync(join(tmpdir(), "gas-broker-axis-"));
  const state = join(run, "state");
  mkdirSync(state);
  const daemons = [];
  let gw = null;
  let kept = false;
  try {
    const broker = {
      ledger: join(run, "ledger.db"),
      gateway: join(run, "b-gw.sock"),
      helper: join(run, "b-helper.sock"),
      proxy: join(run, "b-proxy.sock"),
    };
    const readOnly = policyPathForEnvelope(ENVELOPE.ReadOnly, AUTHORITY_ENV);
    daemons.push(
      await startDaemon(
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
          ...AUTHORITY_ENV,
        },
        [broker.gateway, broker.helper, broker.proxy],
        join(run, "broker.log"),
        15_000,
      ),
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
      : {
          kind: "local_dev",
          runner_bin: runnerBin,
          ...standInAxis(run, binDir),
          i_understand_this_is_not_isolated: true,
        };
    const helperConfig = join(run, "helper.json");
    writeFileSync(
      helperConfig,
      JSON.stringify(
        {
          control_socket: helperSocket,
          state_dir: join(run, "helper-state"),
          export_root: join(run, "export"),
          workspace_roots: [state],
          require_enforcement: true,
          ...(haveVm ? {} : { profile: "standard" }),
          broker: { socket: broker.helper, uid: process.getuid() },
          backend,
        },
        null,
        2,
      ),
    );
    daemons.push(
      await startDaemon(
        "sandbox-helper",
        helperBin,
        ["--config", helperConfig],
        { PATH: process.env.PATH, HOME: process.env.HOME, RUST_LOG: "warn" },
        [helperSocket],
        join(run, "helper.log"),
        120_000,
      ),
    );
    console.log(`  backend ${backend.kind}${haveVm ? "" : " (fallback: no usable /dev/kvm or MICROVM_ARTIFACTS; not isolated)"}`);

    const env = {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      TMPDIR: "/tmp",
      GAS_BROKER_SOCKET: broker.gateway,
      SANDBOX_SOCKET: helperSocket,
      SANDBOX_PROFILE: haveVm ? "high_assurance" : "standard",
      AUDIT_DB: join(run, "gateway", "audit.db"),
      AXIS_STATE_ROOT: state,
      AXIS_WORKSPACE: run,
      AXIS_SESSION: "broker-probe",
      AXIS_USER: "probe",
      GAS_POLICY_ENGINES: "none",
      GAS_SELECTOR: "keyword",
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GPU_TELEMETRY: "off",
      ...AUTHORITY_ENV,
    };
    if (!haveVm && process.env.GAS_LEASE_LIMITS === "off" && gasProfile() === "dev") {
      console.log("  local_dev receipt checks only: GAS_LEASE_LIMITS=off; no cgroup coverage");
      env.GAS_LEASE_LIMITS = "off";
    }
    gw = createUnifiedGateway({ env });
    check(gw.sink.ok(), "the gateway's ledger is the broker process");

    await gw.classifyRequest({ messages: [{ role: "user", content: "investigate and read the logs to inspect the bug" }] });
    const first = await gw.runTool("echo broker-probe-ok");
    check(
      first.ran === true && /broker-probe-ok/.test(first.result?.stdout ?? ""),
      "an admitted run executes in the session sandbox",
      `ran=${first.ran} block=${first.event?.block_reason} out=${JSON.stringify(first.result?.stderr ?? "").slice(0, 300)}`,
    );
    const sandbox = await gw.sandbox.ready;
    const info = sandbox.bindInfo();
    check(info.receipts === true, "the helper reports that it redeems receipts", JSON.stringify(info));
    if (haveVm) {
      check(
        info.backend === "firecracker" && info.assurance === "high" && info.enforcing === true,
        "the sandbox is a Firecracker microVM with AXIS enforcing",
        JSON.stringify(info),
      );
    }
    const receipt = first.receipt;
    const lease = receipt?.lease_id;

    const db = new Database(broker.ledger, { readonly: true });
    const handle = receipt
      ? db.prepare("SELECT session, redeemed_at, redeemed_policy FROM handles WHERE command_id = ?").get(receipt.command_id)
      : null;
    check(
      handle?.session === "broker-probe" && handle?.redeemed_at > 0 && handle?.redeemed_policy === digestFile(readOnly),
      "the broker recorded the redeem, with the ReadOnly policy that ran",
      JSON.stringify(handle),
    );
    check(!existsSync(env.AUDIT_DB), "the gateway never opened a ledger of its own");
    if (AUTHORITY_ENV.GAS_AUTHORITY_MANIFEST) {
      const accepted = db
        .prepare("SELECT data FROM events WHERE event = 'broker.authority_manifest'")
        .all()
        .map((r) => JSON.parse(r.data).version);
      const stamped = db.prepare("SELECT DISTINCT authority_version AS v FROM leases").all().map((r) => r.v);
      check(
        accepted.length === 1 && stamped.length === 1 && stamped[0] === accepted[0],
        "the broker accepted the authority manifest and every lease it minted carries its version",
        `accepted=${JSON.stringify(accepted)} leases=${JSON.stringify(stamped)}`,
      );
    }

    const policyText = (path) => readFileSync(path, "utf8");
    const direct = async (receiptId, policy = policyText(readOnly), argv = ["bash", "-c", "echo must-not-run"]) => {
      try {
        await controlRequest(
          helperSocket,
          {
            operation: "exec",
            spec: {
              sandbox_id: sandbox.handle.sandbox_id,
              axis_mode: "per_call",
              lease_id: lease,
              argv,
              cwd: lease,
              env: {},
              timeout_ms: 20_000,
              policy,
              ...(receiptId ? { receipt: receiptId } : {}),
            },
          },
          { timeoutMs: 40_000 },
        );
        return { ran: true };
      } catch (e) {
        return { ran: false, kind: e.kind, message: e.message };
      }
    };
    const refused = (out, reason) => !out.ran && out.kind === "rejected" && out.message.includes(reason);

    const none = await direct(null);
    check(refused(none, "without a broker receipt"), "an exec with no receipt is refused by the helper", JSON.stringify(none));
    const spent = await direct(receipt?.command_id);
    check(refused(spent, "receipt_spent"), "a spent receipt is refused", JSON.stringify(spent));

    const call = gw.identity.forCall();
    const second = commitRunAdmit(gw.sink, {
      identity: call,
      seq: gw.identity.nextSeq(),
      env: {},
      argvRedacted: ["bash", "-c", "probe"],
      evidence: [],
    });
    check(second?.receipt?.lease_id === lease, "the broker admits a second run on the same lease", JSON.stringify(second?.admission));
    const wide = await direct(
      second?.receipt?.command_id,
      policyText(policyPathForEnvelope(ENVELOPE.WriteCapable, AUTHORITY_ENV)),
    );
    check(refused(wide, "policy_not_entitled"), "a policy the lease is not entitled to is refused", JSON.stringify(wide));

    // A receipt bound to one command (a native Bash call): the helper's own
    // digest of the argv it is about to run must be that one.
    const boundArgv = execArgv("echo bound-ok");
    const bound = commitRunAdmit(gw.sink, {
      identity: gw.identity.forCall(),
      seq: gw.identity.nextSeq(),
      env: {},
      argvRedacted: boundArgv,
      evidence: [],
      native: { tool: "Bash", tool_use_id: "toolu_probe", command_sha256: `sha256:${"0".repeat(64)}`, argv_sha256: execDigest(boundArgv) },
    });
    check(bound?.receipt?.native?.argv_sha256 === execDigest(boundArgv), "the broker binds a native Bash call's receipt to its argv", JSON.stringify(bound?.receipt));
    const other = await direct(bound?.receipt?.command_id, policyText(readOnly), execArgv("echo bound-ok; echo more"));
    check(refused(other, "command_mismatch"), "the helper's exec of another argv on that receipt is refused", JSON.stringify(other));
    const exact = await direct(bound?.receipt?.command_id, policyText(readOnly), boundArgv);
    check(exact.ran === true, "the exact argv on it runs", JSON.stringify(exact));
    const twice = await direct(bound?.receipt?.command_id, policyText(readOnly), boundArgv);
    check(refused(twice, "receipt_spent"), "once", JSON.stringify(twice));

    check(retireLeaseCone(gw.sink, lease).includes(lease), "the broker revokes the lease");
    const late = await direct(second?.receipt?.command_id);
    check(refused(late, "lease_not_active"), "a receipt admitted before the revoke is refused at exec", JSON.stringify(late));
    const after = await gw.runTool("echo after-revoke");
    check(
      after.ran === false && after.event.block_reason === "lease_revoked",
      "the gateway's next call on the revoked lease is refused at admission",
      `ran=${after.ran} block=${after.event?.block_reason}`,
    );

    const redeemed = db.prepare("SELECT COUNT(*) AS n FROM events WHERE event = 'axis.receipt.redeemed'").get().n;
    const unspent = second?.receipt
      ? db.prepare("SELECT redeemed_at FROM handles WHERE command_id = ?").get(second.receipt.command_id)?.redeemed_at
      : 0;
    check(redeemed === 2 && unspent == null, "only the admitted run and the bound one were redeemed", `redeemed=${redeemed} second=${unspent}`);
    db.close();
  } catch (e) {
    fails += 1;
    kept = true;
    console.log(`  FAIL  ${e.message}`);
  } finally {
    if (gw) await gw.close().catch(() => {});
    for (const d of daemons.reverse()) await stop(d);
    if (binDir) rmSync(binDir, { recursive: true, force: true });
    if (fails === 0 && !kept) rmSync(run, { recursive: true, force: true });
    else console.log(`  logs and ledger kept in ${run}`);
  }
}

await main().catch((e) => {
  fails += 1;
  console.log(`  FAIL  ${e.message}`);
});
console.log(fails === 0 ? "broker probe: all checks passed" : `broker probe: ${fails} check(s) failed`);
process.exit(fails === 0 ? 0 : 1);
