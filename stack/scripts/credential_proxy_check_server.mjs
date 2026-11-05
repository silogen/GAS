#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The credential proxy for platforms/halo/probe_credential_proxy.sh, which
// checks its account separation without a GitHub App: the same proxy code
// and settings as credential_proxy_server.mjs, but with a made-up token
// instead of a minted one, and a pretend GitHub that answers 200 only to a
// hop carrying that token. Nothing leaves the host.

import { randomBytes } from "node:crypto";
import { pathToFileURL } from "node:url";

import { GITHUB_CREDENTIAL_HANDLE } from "../shared/effect_grant.js";
import { startCredentialProxy } from "../shared/credential_proxy.js";
import { credentialProxyLayoutProblems, enforceLayout } from "../shared/gas_layout.js";

export function startCheckProxy(env = process.env) {
  const token = `ghs_checkonly_${randomBytes(16).toString("hex")}`;
  const carried = `Basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`;
  const gid = String(env.CREDENTIAL_TICKET_GID || "").trim();
  return startCredentialProxy({
    secret: token,
    handle: GITHUB_CREDENTIAL_HANDLE,
    port: Number(String(env.CREDENTIAL_PROXY_PORT || "").trim() || 0),
    ticketSockPath: String(env.CREDENTIAL_TICKET_SOCK || "").trim() || null,
    ticketSockGid: gid === "" ? null : Number(gid),
    requestUpstream: async (spec) => ({
      status: spec.headers?.authorization === carried ? 200 : 401,
      headers: {},
      body: Buffer.alloc(0),
    }),
    pipeUpstream: (req, res) => {
      req.resume();
      res.writeHead(401);
      res.end();
    },
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const gatewayUid = String(process.env.GATEWAY_UID || "").trim();
  if (gatewayUid && typeof process.getuid === "function" && process.getuid() === Number(gatewayUid)) {
    console.error("credential proxy check: refusing to run as the gateway's uid");
    process.exit(2);
  }
  try {
    enforceLayout({
      component: "credential-proxy check",
      checks: credentialProxyLayoutProblems,
      exposes: "change GAS code and read the App key",
    });
  } catch (e) {
    console.error(e.message);
    process.exit(2);
  }
  try {
    const proxy = await startCheckProxy();
    console.log(`PROXY_READY ${proxy.url}`);
    console.log(`TICKET_SOCK ${proxy.ticketSock}`);
  } catch (e) {
    console.error(`credential proxy check: ${e.message}`);
    process.exit(1);
  }
}
