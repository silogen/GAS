#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe for per-person sign-in to outside MCP servers
// (mcp-signin-halo-test.sh). Test only: it stands in for the authorization
// server and the MCP server.
//
//   serve <dir>                 as whoever runs it: a broker process, the
//                               credential proxy with its sign-in socket, three
//                               gateways (a, b, c) on the broker's ledger, each
//                               at its own session door, and the stand-ins. The
//                               doors and the sign-in socket are open to every
//                               account (0666): the kernel says who asked. A
//                               device code is approved as "uid-<the uid the
//                               kernel named>", so whoami says whose token a
//                               session used. One JSON line when ready; SIGTERM
//                               stops it and writes <dir>/issued.txt, every token
//                               the stand-in issued.
//   fakes <dir>                 the stand-ins alone, for the installed services:
//                               <dir>/servers.json names the MCP server with
//                               "auth": "person"; a person approves a device
//                               code at the verification URI with &login=<them>
//   tools <port>                the gateway's /mcp tool names, as the harness sees them
//   call <port> <tool>          one call: {"isError", "text"}. Both send MCP_TOKEN,
//                               else the token in the file MCP_TOKEN_FILE names
//                               (session_door.mjs start --token-file), else the
//                               pinned token, which a gateway refuses once its
//                               session has started at the door
//   token <sock> <server> <url> <lease> <uid>
//                               ask the ticket socket for a person's token as the
//                               gateway would; prints the answer, never the token

import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { brokerChecker } from "../broker/client.js";
import { createUnifiedGateway } from "../gateway/unified_server.js";
import { personTokenHttp, startCredentialProxy } from "../shared/credential_proxy.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { readPeerCred } from "../shared/peercred.js";
import { personServersFromEnv } from "../shared/person_auth.js";
import { PersonSignin, PersonTokenStore } from "../shared/person_signin.js";
import { startFakeAuthorizationServer } from "../shared/testing/fake_authorization_server.js";
import { startFakeBearerMcpServer } from "../shared/testing/fake_bearer_mcp_server.js";

const [cmd, ...args] = process.argv.slice(2);
const TOKEN = "probe";

async function harness(port, fn) {
  const client = new Client({ name: "halo-probe", version: "0.1.0" });
  const tokenFile = String(process.env.MCP_TOKEN_FILE || "").trim();
  const token = String(process.env.MCP_TOKEN || "").trim() || (tokenFile ? readFileSync(tokenFile, "utf8").trim() : "") || TOKEN;
  await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  try {
    return await fn(client);
  } finally {
    await client.close();
  }
}

async function fakes(dir) {
  const as = await startFakeAuthorizationServer();
  const mcp = await startFakeBearerMcpServer({ authorizationServer: as });
  const servers = [{ name: "docs", url: mcp.url, auth: "person", oauth: { authorization_server: as.issuer, client_id: "gas-test", scopes: ["read"] } }];
  writeFileSync(join(dir, "servers.json"), `${JSON.stringify(servers, null, 2)}\n`, { mode: 0o644 });
  return { as, mcp, servers: JSON.stringify(servers) };
}

async function serve(dir) {
  const bin = String(process.env.GAS_PEERCRED_BIN || "").trim();
  if (!bin) throw new Error("GAS_PEERCRED_BIN: the helper that reads who asks");
  const brokerEnv = {
    PATH: process.env.PATH,
    GAS_LAYOUT: "user",
    BROKER_AUDIT_DB: join(dir, "ledger", "audit.db"),
    BROKER_GATEWAY_SOCKET: join(dir, "broker-gateway.sock"),
    BROKER_HELPER_SOCKET: join(dir, "broker-helper.sock"),
    BROKER_PROXY_SOCKET: join(dir, "broker-proxy.sock"),
    AXIS_POLICY: policyPathForEnvelope(ENVELOPE.ReadOnly, {}),
  };
  mkdirSync(join(dir, "ledger"), { recursive: true, mode: 0o700 });
  const broker = spawn(process.execPath, [fileURLToPath(new URL("../broker/brokerd.mjs", import.meta.url))], { env: brokerEnv, stdio: ["ignore", "ignore", "pipe"] });
  await new Promise((resolve, reject) => {
    let err = "";
    broker.stderr.on("data", (c) => {
      err += c;
      if (err.includes("broker listening")) resolve();
    });
    broker.on("exit", (code) => reject(new Error(`brokerd exited ${code}: ${err}`)));
  });
  const { as, mcp, servers } = await fakes(dir);
  const signin = new PersonSignin({
    servers: personServersFromEnv({ GAS_MCP_SERVERS: servers }),
    store: new PersonTokenStore(join(dir, "cred", "tokens.json")),
    broker: brokerChecker({ socketPath: brokerEnv.BROKER_PROXY_SOCKET }),
    log: (m) => console.error(m),
  });
  // The person enters the code as soon as it is shown, as "uid-<kernel uid>".
  const start = signin.start.bind(signin);
  signin.start = async (uid, server) => {
    const s = await start(uid, server);
    if (s.ok && s.flow === "device") as.approve(s.user_code, `uid-${uid}`);
    return s;
  };
  const proxy = await startCredentialProxy({
    ticketSockPath: join(dir, "ticket.sock"),
    person: {
      signin,
      sockPath: join(dir, "signin.sock"),
      peerOf: (socket) => {
        const peer = readPeerCred(socket, bin);
        return peer && !peer.skipped ? peer : null;
      },
      // This probe's proxy runs as the account that signs in; the installed one is gas-cred.
      ownUid: null,
      log: (m) => console.error(m),
    },
  });
  chmodSync(proxy.signinSock, 0o666);
  const exec = async () => ({ code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
  const gateways = {};
  const open = [];
  for (const name of ["a", "b", "c"]) {
    const door = join(dir, `door-${name}.sock`);
    const gw = createUnifiedGateway({
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        GAS_PEERCRED_BIN: bin,
        AUDIT_DB: join(dir, `gw-${name}`, "audit.db"),
        GAS_BROKER_SOCKET: brokerEnv.BROKER_GATEWAY_SOCKET,
        GAS_LAYOUT: "user",
        GAS_POLICY_ENGINES: "none",
        AXIS_SESSION: `ms-${name}-${process.pid}`,
        AXIS_WORKSPACE: dir,
        AXIS_STATE_ROOT: join(dir, "state"),
        LEMON_CLASSIFY: "off",
        DEVICE_SAMPLE_INTERVAL_MS: "0",
        GATEWAY_MCP_TOKEN: TOKEN,
        GATEWAY_SESSION_DOOR: door,
        GATEWAY_CREDENTIAL_TICKET_SOCK: proxy.ticketSock,
        GAS_SIGNIN_SOCK: proxy.signinSock,
        GAS_MCP_SERVERS: servers,
      },
      exec,
    });
    open.push(gw);
    await gw.door.listen();
    chmodSync(door, 0o666);
    await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
    gateways[name] = { door, port: gw.httpServer.address().port, audit_db: join(dir, `gw-${name}`, "audit.db") };
  }
  console.log(
    JSON.stringify({
      ready: true,
      signin: proxy.signinSock,
      ticket: proxy.ticketSock,
      mcp: mcp.url,
      broker: brokerEnv.BROKER_GATEWAY_SOCKET,
      ledger: brokerEnv.BROKER_AUDIT_DB,
      store: join(dir, "cred", "tokens.json"),
      gateways,
    }),
  );
  process.on("SIGTERM", async () => {
    writeFileSync(join(dir, "issued.txt"), `${as.issuedTokens().join("\n")}\n`);
    for (const gw of open) {
      await new Promise((r) => gw.httpServer.close(() => r()));
      await gw.close().catch(() => {});
    }
    await proxy.close();
    await mcp.close();
    await as.close();
    broker.kill("SIGTERM");
    process.exit(0);
  });
}

if (cmd === "serve") {
  await serve(args[0]);
} else if (cmd === "fakes") {
  const { as, mcp } = await fakes(args[0]);
  console.log(JSON.stringify({ ready: true, issuer: as.issuer, mcp: mcp.url, servers: join(args[0], "servers.json") }));
  process.on("SIGTERM", async () => {
    writeFileSync(join(args[0], "issued.txt"), `${as.issuedTokens().join("\n")}\n`);
    await mcp.close();
    await as.close();
    process.exit(0);
  });
} else if (cmd === "tools") {
  console.log(JSON.stringify(await harness(args[0], async (c) => (await c.listTools()).tools.map((t) => t.name))));
} else if (cmd === "call") {
  const res = await harness(args[0], (c) => c.callTool({ name: args[1], arguments: {} }));
  console.log(JSON.stringify({ isError: res.isError === true, text: res.content.map((b) => b.text).join("") }));
} else if (cmd === "token") {
  const [sock, server, url, lease, uid] = args;
  const out = await personTokenHttp(sock, { server, url, lease_id: lease, uid: Number(uid), session: "halo-probe" });
  console.log(JSON.stringify({ ok: out.ok, reason: out.reason ?? null }));
} else {
  console.error("usage: person_signin_halo_probe.mjs serve <dir> | fakes <dir> | tools <port> | call <port> <tool> | token <sock> <server> <url> <lease> <uid>");
  process.exit(2);
}
