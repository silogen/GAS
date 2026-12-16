#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What gas.ps1 e2e checks of the broker and the low-integrity gateway, one
// mode per run:
//
//   node isolation_check.mjs low --ledger FILE --deny PIPE,... --reach PIPE,...
//     Run at low integrity, as the gateway is (gas.ps1 Start-Daemon -Low):
//     the ledger cannot be opened for writing, no --deny pipe can be opened,
//     and every --reach pipe can.
//   node isolation_check.mjs receipts --helper PIPE
//     An exec without a receipt, and one with a receipt the broker never
//     minted, are refused by the helper before they reach the session VM.
//   node isolation_check.mjs ledger --ledger FILE [--harness 0]
//     After the session: the helper redeemed the harness start (unless
//     --harness 0: Claude Code ran on the host) and the run calls with the
//     broker, which recorded each.
//
// Prints one line per check and exits 0 when all hold, 1 when one does not.

import { openSync, closeSync } from "node:fs";
import net from "node:net";
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";

import { controlRequest } from "../../isolation_sandbox/client/isolation_sandbox.js";

const [mode, ...rest] = process.argv.slice(2);
const opts = {};
for (let i = 0; i < rest.length; i += 2) opts[rest[i].replace(/^--/, "")] = rest[i + 1];
const list = (v) => String(v || "").split(",").filter(Boolean);

let failed = 0;
const check = (ok, what, detail = "") => {
  if (!ok) failed++;
  console.log(`${ok ? "ok  " : "FAIL"} ${what}${detail ? `: ${detail}` : ""}`);
};

const dial = (pipe) =>
  new Promise((resolve) => {
    const s = net.connect(pipe);
    const done = (r) => {
      s.destroy();
      resolve(r);
    };
    s.once("connect", () => done("connected"));
    s.once("error", (e) => done(e.code || e.message));
    setTimeout(() => done("timeout"), 3000);
  });

if (mode === "low") {
  const groups = execFileSync("whoami", ["/groups"], { encoding: "utf8" });
  // The label's name is in the system's language; its SID is not.
  check(/\bS-1-16-4096\b/.test(groups), "runs at low integrity");
  try {
    closeSync(openSync(opts.ledger, "r+"));
    check(false, `the ledger cannot be written (${opts.ledger})`, "opened for writing");
  } catch (e) {
    check(e.code === "EPERM" || e.code === "EACCES", `the ledger cannot be written (${opts.ledger})`, e.code);
  }
  for (const pipe of list(opts.deny)) {
    const r = await dial(pipe);
    check(r === "EPERM" || r === "EACCES", `cannot open ${pipe}`, r);
  }
  for (const pipe of list(opts.reach)) {
    const r = await dial(pipe);
    check(r === "connected", `reaches ${pipe}`, r);
  }
} else if (mode === "receipts") {
  const listed = await controlRequest(opts.helper, { operation: "list" });
  const handle = listed.handles?.[0];
  check(Boolean(handle), "the session has a sandbox to ask about", `${listed.handles?.length ?? 0} live`);
  check(handle?.receipts === true, "the helper says it redeems receipts", JSON.stringify(handle?.receipts));
  const exec = (receipt) =>
    controlRequest(opts.helper, {
      operation: "exec",
      spec: {
        sandbox_id: handle?.sandbox_id ?? "none",
        axis_mode: "per_call",
        lease_id: "isolation-check",
        argv: ["/bin/true"],
        cwd: "isolation-check",
        env: {},
        timeout_ms: 10_000,
        policy: "version: 1\n",
        ...(receipt ? { receipt } : {}),
      },
    }).then(
      () => "ran",
      (e) => e.message,
    );
  const without = await exec(null);
  check(/exec without a broker receipt/.test(without), "an exec without a receipt is refused", without);
  const forged = await exec(`run:${handle?.session_id ?? "x"}:forged:0`);
  check(/receipt refused/.test(forged), "an exec with a receipt the broker did not mint is refused", forged);
} else if (mode === "ledger") {
  const Database = createRequire(import.meta.url)("better-sqlite3");
  const db = new Database(opts.ledger, { readonly: true });
  const count = (event) => db.prepare("SELECT count(*) AS n FROM events WHERE event = ?").get(event).n;
  const harness = count("axis.harness.redeemed");
  const runs = count("axis.receipt.redeemed");
  db.close();
  if (opts.harness !== "0") check(harness >= 1, "the broker recorded the harness start's receipt", `${harness}`);
  check(runs >= 1, "the broker recorded the run calls' receipts", `${runs}`);
} else {
  console.error("usage: isolation_check.mjs low|receipts|ledger ...");
  process.exit(2);
}
process.exit(failed ? 1 : 0);
