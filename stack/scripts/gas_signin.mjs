#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Sign in to an outside MCP server as yourself ("auth": "person" in
// GAS_MCP_SERVERS). The credential proxy reads who runs this from the kernel
// and keeps the tokens on this host (shared/person_signin.js); your sessions
// then reach the server as you, and nobody else's do.
//
//   node scripts/gas_signin.mjs <server> [--sock PATH]             sign in
//   node scripts/gas_signin.mjs --status [--sock PATH]             what you are signed in to
//   node scripts/gas_signin.mjs --signout <server> [--sock PATH]   forget your tokens for it
//
// --sock defaults to GAS_SIGNIN_SOCK, else /run/gas-cred/signin.sock. With the
// device flow it prints a code and a URL to open on any machine, and waits.
// With the code flow it prints a URL to open in a browser, then asks for the
// address the browser lands on, which may not load: copy it from the address
// bar. A session started before you signed in goes without the server.
// Exits 0 on success, 1 when the proxy refuses (the reason on stderr), 2 when
// it cannot be reached.

import { request } from "node:http";
import { createInterface } from "node:readline/promises";

import { DEFAULT_SIGNIN_SOCK } from "../shared/person_auth.js";

const args = process.argv.slice(2);
const valueOf = (flag) => {
  const at = args.indexOf(flag);
  return at >= 0 ? String(args[at + 1] ?? "").trim() : null;
};
const sock = (valueOf("--sock") ?? process.env.GAS_SIGNIN_SOCK ?? "").trim() || DEFAULT_SIGNIN_SOCK;
const status = args.includes("--status");
const signout = valueOf("--signout");
const positional = args.filter((a, i) => !a.startsWith("--") && args[i - 1] !== "--sock" && args[i - 1] !== "--signout");
const server = signout ?? positional[0] ?? null;
if (signout === "" || positional.length > (signout === null ? 1 : 0) || (status ? server !== null : !server)) {
  console.error("usage: node gas_signin.mjs <server> | --status | --signout <server>  [--sock PATH]  (or set GAS_SIGNIN_SOCK)");
  process.exit(2);
}

/** One ask on the sign-in socket: { status, body }; rejects when the proxy cannot be reached. */
function ask(method, path, body = null, timeoutMs = 60_000) {
  const text = body === null ? "" : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath: sock,
        method,
        path,
        agent: false,
        timeout: timeoutMs,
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
    req.on("timeout", () => req.destroy(new Error(`the credential proxy did not answer within ${Math.round(timeoutMs / 1000)} s`)));
    req.on("error", reject);
    req.end(text || undefined);
  });
}

async function askOrExit(...a) {
  try {
    return await ask(...a);
  } catch (e) {
    console.error(`[gas-signin] ${sock}: ${e.message || e}`);
    process.exit(2);
  }
}

function refusedExit(answer) {
  const b = answer.body ?? {};
  console.error(`[gas-signin] refused: ${b.reason ?? `HTTP ${answer.status}`}${b.detail ? `: ${b.detail}` : ""}`);
  process.exit(1);
}

const when = (s) => (Number.isFinite(s) ? new Date(s * 1000).toISOString().replace(/\.\d+Z$/, "Z") : null);

if (status) {
  const answer = await askOrExit("GET", "/signin/status");
  if (answer.status !== 200) refusedExit(answer);
  console.log(`uid ${answer.body.uid}:`);
  for (const s of answer.body.servers ?? []) {
    const detail = s.signed_in
      ? `signed in${s.scope ? `, scope ${s.scope}` : ""}${when(s.expires_at) ? `, token until ${when(s.expires_at)}` : ""}${s.refreshable ? ", refreshable" : ""}`
      : "not signed in";
    console.log(`  ${s.server}  ${detail}`);
  }
  process.exit(0);
}

if (signout !== null) {
  const answer = await askOrExit("POST", "/signout", { server: signout });
  if (answer.status !== 200) refusedExit(answer);
  console.log(answer.body.was_signed_in ? `Signed out of ${signout}: the proxy no longer holds your tokens for it.` : `You were not signed in to ${signout}.`);
  process.exit(0);
}

const started = await askOrExit("POST", "/signin/start", { server });
if (started.status !== 200) refusedExit(started);
const s = started.body;
let finish;
if (s.flow === "device") {
  console.log(`To sign in to ${server}, open ${s.verification_uri} on any machine and enter the code\n\n    ${s.user_code}\n`);
  if (s.verification_uri_complete) console.log(`(or open ${s.verification_uri_complete})\n`);
  console.log(`Waiting for you to finish there; the code expires in ${Math.max(1, Math.round(s.expires_in / 60))} minute(s).`);
  finish = await askOrExit("POST", "/signin/finish", { signin_id: s.signin_id }, (s.expires_in + 60) * 1000);
} else {
  console.log(`To sign in to ${server}, open this address in a browser, on any machine:\n\n    ${s.authorization_url}\n`);
  console.log(`When you have signed in, the browser goes to ${s.redirect_uri}..., which may not load.`);
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const landed = (await rl.question("Paste the address it went to, from the address bar: ")).trim();
  rl.close();
  finish = await askOrExit("POST", "/signin/finish", { signin_id: s.signin_id, redirect: landed });
}
if (finish.status !== 200) refusedExit(finish);
const f = finish.body;
console.log(
  `Signed in to ${server} as uid ${f.uid}${f.scope ? ` (scope ${f.scope})` : ""}. ` +
    `Sessions you start from now on reach ${server} as you${f.refreshable ? "" : `, until the token expires${when(f.expires_at) ? ` at ${when(f.expires_at)}` : ""}`}.`,
);
