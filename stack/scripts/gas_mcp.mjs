#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Add, list or remove one of your own HTTPS MCP servers (gateway/desk_mcp.js).
// The gateway stays up, and so does the session. A command is still an
// operator install: containing it needs an account and a policy.
//
//   node scripts/gas_mcp.mjs list   [--door PATH] [--sock PATH]
//   node scripts/gas_mcp.mjs add    --name NAME --url https://... [--header NAME]... [--door PATH] [--sock PATH]
//   node scripts/gas_mcp.mjs remove --name NAME [--door PATH] [--sock PATH]
//
// --header names a header the server needs, such as Authorization. Its value
// is never on the command line: this asks for it, without echo on a
// terminal (one line per header from stdin otherwise), and sends it to the
// credential proxy's sign-in socket, which keeps it under your uid
// (shared/desk_secrets.js). The gateway is told the header's name only.
//
// --door defaults to GATEWAY_SESSION_DOOR, else /run/gas-session/door.sock;
// --sock to GAS_SIGNIN_SOCK, else /run/gas-cred/signin.sock. Prints the
// gateway's answer as JSON. Exits 0 when the server is saved or removed; 1
// when the gateway or the proxy refuses, or a saved server was not offered;
// 2 when the door or the proxy cannot be reached.

import { request } from "node:http";

import { askDeskMcp } from "../gateway/session_door.js";
import { DEFAULT_SIGNIN_SOCK } from "../shared/person_auth.js";

const [cmd, ...rest] = process.argv.slice(2);
const valueOf = (flag) => {
  const at = rest.indexOf(flag);
  return at >= 0 ? rest[at + 1] : null;
};
const door = (valueOf("--door") ?? process.env.GATEWAY_SESSION_DOOR ?? "").trim() || "/run/gas-session/door.sock";
const sock = (valueOf("--sock") ?? process.env.GAS_SIGNIN_SOCK ?? "").trim() || DEFAULT_SIGNIN_SOCK;
const name = valueOf("--name");
const url = valueOf("--url");
const headers = [];
for (let i = 0; i < rest.length; i += 1) {
  if (rest[i] === "--header") headers.push(rest[i + 1] ?? "");
}

const usage =
  "usage: node gas_mcp.mjs list | add --name NAME --url https://... [--header NAME]... | remove --name NAME  [--door PATH] [--sock PATH]";
const known = new Set(["--door", "--sock", "--name", "--url", "--header"]);
const flagsOk =
  rest.every((a, i) => (a.startsWith("--") ? known.has(a) : rest[i - 1]?.startsWith("--"))) &&
  rest.every((a, i) => !a.startsWith("--") || (rest[i + 1] && !rest[i + 1].startsWith("--")));
if (
  !flagsOk ||
  (cmd !== "list" && cmd !== "add" && cmd !== "remove") ||
  (cmd === "list" && (name !== null || url !== null || headers.length)) ||
  (cmd === "remove" && (!name || url !== null || headers.length)) ||
  (cmd === "add" && (!name || !url)) ||
  headers.some((h) => !/^[A-Za-z0-9-]{1,64}$/.test(h)) ||
  [name, url].some((v) => v === "")
) {
  console.error(usage);
  process.exit(2);
}

/** One ask on the credential proxy's sign-in socket: { status, body }; rejects when it cannot be reached. */
function askProxy(method, path, body = null) {
  const text = body === null ? "" : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath: sock,
        method,
        path,
        agent: false,
        timeout: 30_000,
        ...(text ? { headers: { "content-type": "application/json", "content-length": Buffer.byteLength(text) } } : {}),
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          let json = null;
          try {
            json = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } catch {
            /* not JSON */
          }
          resolve({ status: res.statusCode, body: json ?? {} });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("the credential proxy did not answer within 30 s")));
    req.on("error", reject);
    req.end(text || undefined);
  });
}

let stdinLines = null;
async function nextStdinLine() {
  if (!stdinLines) {
    const chunks = [];
    for await (const c of process.stdin) chunks.push(c);
    stdinLines = Buffer.concat(chunks).toString("utf8").split(/\r?\n/);
  }
  return stdinLines.shift() ?? "";
}

/** A value read without echo from a terminal, or the next line of stdin. */
function askHidden(prompt) {
  if (!process.stdin.isTTY) return nextStdinLine();
  return new Promise((resolve) => {
    process.stderr.write(prompt);
    const input = process.stdin;
    input.setRawMode(true);
    input.resume();
    let value = "";
    const onData = (buf) => {
      for (const ch of buf.toString("utf8")) {
        if (ch === "\r" || ch === "\n") {
          input.setRawMode(false);
          input.pause();
          input.off("data", onData);
          process.stderr.write("\n");
          resolve(value);
          return;
        }
        if (ch === "\u0003") {
          input.setRawMode(false);
          process.stderr.write("\n");
          process.exit(130);
        }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else value += ch;
      }
    };
    input.on("data", onData);
  });
}

function unreachable(what, path, e) {
  console.error(`[gas-mcp] ${what} ${path}: ${e.message || e}`);
  process.exit(2);
}

// The header values are set before the door checks the add, so a name already
// listed is refused here, before anything is set. The proxy keeps what a set
// replaced until it is committed, and an undo puts back only what this set.
let setId = null;
const undoSecret = () => (setId ? askProxy("POST", "/desk/secret/undo", { server: name, set_id: setId }).catch(() => {}) : null);

if (cmd === "add" && headers.length) {
  let listed;
  try {
    listed = await askDeskMcp(door, { op: "list", body: null });
  } catch (e) {
    unreachable("the session door at", door, e);
  }
  const operator = (listed.body?.operator ?? []).some((s) => s.name === name);
  if (operator || (listed.body?.desk ?? []).some((s) => s.name === name)) {
    const refusal = operator
      ? { error: "operator_server", detail: `${name} is an operator server; a desk user does not replace it` }
      : { error: "already_listed", detail: `${name} is already on your list; remove it first` };
    console.log(JSON.stringify(refusal, null, 2));
    console.error(`[gas-mcp] refused (${refusal.error}): ${refusal.detail}. Nothing was set.`);
    process.exit(1);
  }
  const values = {};
  for (const h of headers) {
    const v = (await askHidden(`${h} for ${name}: `)).trim();
    if (!v) {
      console.error(`[gas-mcp] no value for ${h}; nothing was saved`);
      process.exit(1);
    }
    values[h] = v;
  }
  let set;
  try {
    set = await askProxy("POST", "/desk/secret", { server: name, url, headers: values });
  } catch (e) {
    unreachable("the credential proxy at", sock, e);
  }
  if (set.status !== 200) {
    const why = set.body?.reason === "not_found" ? "this install keeps no desk server secrets (install with --desk-secrets on)" : set.body?.detail ?? set.body?.reason ?? `HTTP ${set.status}`;
    console.error(`[gas-mcp] the credential proxy refused: ${why}`);
    process.exit(1);
  }
  setId = set.body?.set_id ?? null;
}

const body = cmd === "list" ? null : cmd === "remove" ? { name } : { name, url, ...(headers.length ? { headers } : {}) };
let answer;
try {
  answer = await askDeskMcp(door, { op: cmd, body });
} catch (e) {
  await undoSecret();
  unreachable("the session door at", door, e);
}

if (cmd === "list") {
  let held = null;
  try {
    const st = await askProxy("GET", "/desk/status");
    if (st.status === 200) held = st.body?.servers ?? [];
  } catch {
    /* no proxy: no header values on this install */
  }
  console.log(JSON.stringify({ ...(answer.body ?? {}), ...(held ? { secrets: held } : {}) }, null, 2));
} else {
  console.log(JSON.stringify(answer.body ?? {}, null, 2));
}
if (answer.status !== 200) {
  await undoSecret();
  console.error(`[gas-mcp] refused (${answer.body?.error ?? `HTTP ${answer.status}`}): ${answer.body?.detail ?? ""}`);
  process.exit(1);
}
if (setId) await askProxy("POST", "/desk/secret/commit", { server: name, set_id: setId }).catch(() => {});
if (cmd === "remove") {
  await askProxy("POST", "/desk/secret/remove", { server: name }).catch(() => {});
  console.error(`[gas-mcp] ${answer.body?.removed} was removed, and its header values with it. The gateway stays up.`);
} else if (cmd === "add" && answer.body?.pending) {
  console.error(`[gas-mcp] ${answer.body.name} is saved. It is offered when the session starts. The gateway stays up.`);
} else if (cmd === "add" && answer.body?.error) {
  console.error(`[gas-mcp] ${answer.body.name} is saved, and was not offered: ${answer.body.error}. The gateway stays up.`);
  process.exit(1);
} else if (cmd === "add") {
  const tools = answer.body?.offered?.length ? answer.body.offered.join(", ") : "no tools";
  console.error(`[gas-mcp] ${answer.body?.name} is offered (${tools}). A harness that already took its tool list takes it again on its next start. The gateway stays up.`);
}
