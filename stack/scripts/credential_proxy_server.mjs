#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing credential proxy. Mints a GitHub App installation token
// scoped with repository_ids and contents:write to the catalog dest, pins
// the 201 repositories[] + permissions. Key file only (mode 600); env PEM
// is refused. No GITHUB_PAT fallback: missing App material exits before
// listen. Gateway processes talk only in handles and tickets.
//
// Run as its own uid so the gateway cannot read the App key:
//   GATEWAY_UID              refuse to start under this uid
//   CREDENTIAL_TICKET_SOCK   fixed ticket socket path (default: a fresh one in tmpdir)
//   CREDENTIAL_TICKET_GID    group of the ticket socket (the gateway's), mode 0660
//   GAS_BROKER_PROXY_SOCKET, GAS_BROKER_UID
//                            the broker checks every ticket's purpose (required in production)
//   CREDENTIAL_PROXY_PORT    the git hop's loopback port (default: any free one)
// GAS_LAYOUT=system (the default) also refuses a key, catalog, code or socket
// directory another account could change, and a ticket group with anyone in
// it but the gateway's account (shared/gas_layout.js).

import { GITHUB_CREDENTIAL_HANDLE } from "../shared/effect_grant.js";
import { startCredentialProxy } from "../shared/credential_proxy.js";
import { defaultCatalogPath, githubCatalogDest, loadCatalogFile } from "../shared/catalog.js";
import { isProduction, loadPinnedCatalog } from "../shared/gas_profile.js";
import { credentialProxyLayoutProblems, enforceLayout } from "../shared/gas_layout.js";
import { GithubAppMinter, readGithubAppConfig, scrubStandingGithubEnv } from "../shared/github_app_token.js";
import { brokerCheckerFromEnv } from "../broker/client.js";

const gatewayUid = String(process.env.GATEWAY_UID || "").trim();
if (gatewayUid && typeof process.getuid === "function" && process.getuid() === Number(gatewayUid)) {
  console.error("credential proxy: refusing to run as the gateway's uid");
  process.exit(2);
}

let broker;
try {
  broker = brokerCheckerFromEnv(process.env, { production: isProduction(process.env) });
} catch (e) {
  console.error(`credential proxy: ${e.message}`);
  process.exit(1);
}

try {
  enforceLayout({
    component: "credential-proxy",
    checks: credentialProxyLayoutProblems,
    exposes: "change GAS code and read the GitHub App key",
  });
} catch (e) {
  console.error(e.message);
  process.exit(2);
}

scrubStandingGithubEnv(process.env);

const app = readGithubAppConfig(process.env);
if (!app.ok) {
  console.error("credential proxy: github_app_config");
  process.exit(1);
}

let dest;
try {
  const path = process.env.CATALOG_PATH || defaultCatalogPath();
  const catalog = loadPinnedCatalog(process.env, { path, log: (...a) => console.error("credential proxy:", ...a) });
  if (!catalog) throw new Error("catalog did not load");
  dest = githubCatalogDest(catalog);
} catch {
  console.error("credential proxy: catalog");
  process.exit(1);
}
if (!dest.ok) {
  console.error(`credential proxy: ${dest.reason}`);
  process.exit(1);
}

const minter = new GithubAppMinter({
  appId: app.appId,
  installationId: app.installationId,
  privateKey: app.privateKey,
  repositoryId: dest.repository_id,
  catalogRepo: dest.repo,
});
const minted = await minter.mint();
if (!minted.ok) {
  console.error(`credential proxy: ${minted.reason}`);
  process.exit(1);
}

const ticketGid = String(process.env.CREDENTIAL_TICKET_GID || "").trim();
const port = String(process.env.CREDENTIAL_PROXY_PORT || "").trim();
let proxy;
try {
  proxy = await startCredentialProxy({
    secret: minted.token,
    handle: GITHUB_CREDENTIAL_HANDLE,
    minter,
    broker,
    port: port === "" ? 0 : Number(port),
    ticketSockPath: String(process.env.CREDENTIAL_TICKET_SOCK || "").trim() || null,
    ticketSockGid: ticketGid === "" ? null : Number(ticketGid),
  });
} catch (e) {
  console.error(`credential proxy: ${e.message}`);
  process.exit(1);
}
console.log(`PROXY_READY ${proxy.url}`);
console.log(`TICKET_SOCK ${proxy.ticketSock}`);
