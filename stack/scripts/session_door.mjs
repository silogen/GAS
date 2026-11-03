#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Start a gateway's session at its session door (gateway/session_door.js), as
// whoever runs this: the gateway reads this process's uid from the kernel and
// the session is that account's.
//
//   node scripts/session_door.mjs start [--door PATH]   start it, or get it again
//   node scripts/session_door.mjs show  [--door PATH]   the session, and who the kernel says you are
//
// --door defaults to GATEWAY_SESSION_DOOR. Prints the gateway's answer as JSON.
// Exits 0 on success, 1 when the gateway refuses (its reason on stderr), 2 when
// the door cannot be reached.

import { askSessionDoor } from "../gateway/session_door.js";

const [cmd, ...rest] = process.argv.slice(2);
const at = rest.indexOf("--door");
const door = (at >= 0 ? rest[at + 1] : process.env.GATEWAY_SESSION_DOOR || "").trim();
if ((cmd !== "start" && cmd !== "show") || !door) {
  console.error("usage: node session_door.mjs start|show [--door PATH]  (or set GATEWAY_SESSION_DOOR)");
  process.exit(2);
}

let answer;
try {
  answer = await askSessionDoor(door, { start: cmd === "start" });
} catch (e) {
  console.error(`[session-door] ${door}: ${e.message || e}`);
  process.exit(2);
}
console.log(JSON.stringify(answer.body ?? {}, null, 2));
if (answer.status !== 200) {
  console.error(`[session-door] refused: ${answer.body?.error ?? `HTTP ${answer.status}`}`);
  process.exit(1);
}
