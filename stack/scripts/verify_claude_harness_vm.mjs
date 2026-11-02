#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Stage 3 done-when: a guest process produced llm.request (same session id)
// with SANDBOX_SOCKET set. HTTP 200 is not enough.

import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../package.json"));
const Database = require("better-sqlite3");

const dbPath = process.env.AUDIT_DB;
const session = process.env.AXIS_SESSION;
if (!dbPath || !existsSync(dbPath)) {
  console.error("verify_claude_harness_vm: AUDIT_DB missing");
  process.exit(1);
}

const db = new Database(dbPath, { readonly: true, fileMustExist: true });
const requests = db
  .prepare("SELECT data FROM events WHERE event='llm.request' ORDER BY id")
  .all()
  .map((r) => JSON.parse(r.data));
// A request the session channel refused reached the gateway but is not a completion.
const refused = requests.filter((e) => e.decision === "block");
const llm = requests.filter((e) => e.decision !== "block");
if (refused.length) {
  console.log(`refused on the session channel: ${refused.map((e) => e.request?.endpoint).join(", ")}`);
}
const tool = db
  .prepare("SELECT data FROM events WHERE event='axis.toolcall' ORDER BY id")
  .all()
  .map((r) => JSON.parse(r.data));
const intent = db
  .prepare("SELECT data FROM events WHERE event='axis.toolcall.intent' ORDER BY id")
  .all()
  .map((r) => JSON.parse(r.data));

if (!llm.length) {
  console.error(`FAIL: no forwarded llm.request (HTTP 200 on the splice is not enough; ${refused.length} refused)`);
  process.exit(1);
}
const sid = (e) => e.identity?.session || e.identity?.session_id || e.session;
const sameSession = llm.filter((e) => !session || sid(e) === session);
if (session && sameSession.length === 0) {
  console.error(`FAIL: llm.request rows exist but none match AXIS_SESSION=${session}`);
  console.error(JSON.stringify(llm[0]?.identity || llm[0], null, 2).slice(0, 500));
  process.exit(1);
}

const sandboxRows = tool.filter((e) => e.sandbox?.backend === "firecracker" || e.sandbox?.backend === "high");
console.log(`llm.request=${llm.length} session_match=${sameSession.length || llm.length}`);
console.log(`axis.toolcall=${tool.length} intent=${intent.length} firecracker_toolcalls=${sandboxRows.length}`);
if (process.env.REQUIRE_TOOLCALL === "1" && tool.length === 0) {
  console.error("FAIL: REQUIRE_TOOLCALL=1 but no axis.toolcall");
  process.exit(1);
}
if (process.env.REQUIRE_INTENT === "1" && intent.length === 0) {
  console.error("FAIL: REQUIRE_INTENT=1 but no axis.toolcall.intent");
  process.exit(1);
}
if (process.env.REQUIRE_FIRECRACKER === "1" && sandboxRows.length === 0) {
  console.error("FAIL: REQUIRE_FIRECRACKER=1 but no firecracker/high axis.toolcall");
  process.exit(1);
}
console.log("verify_claude_harness_vm: PASS");
