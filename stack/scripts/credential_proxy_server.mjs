#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing credential proxy. Mints a GitHub App installation token
// scoped with repository_ids and contents:write to the catalog dest, pins
// the 201 repositories[] + permissions. Key file only (mode 600); env PEM
// is refused. No GITHUB_PAT fallback: App material that is named but missing
// exits before listen. Gateway processes talk only in handles and tickets.
//
// With GAS_MCP_SERVERS naming "auth": "person" servers it also holds each
// person's tokens for them (shared/person_signin.js): people sign in on its
// sign-in socket (scripts/gas_signin.mjs), and the gateway gets one request's
// token at a time. With person servers and no App it runs for sign-in alone.
// With CREDENTIAL_DESK_SECRETS=on it also holds the header values of desk
// users' own MCP servers (shared/desk_secrets.js), set on the same sign-in
// socket (scripts/gas_mcp.mjs), in the same store.
//
// Run as its own uid so the gateway cannot read the App key or the tokens:
//   GATEWAY_UID              refuse to start under this uid; refuse sign-in from it
//   CREDENTIAL_TICKET_SOCK   fixed ticket socket path (default: a fresh one in tmpdir)
//   CREDENTIAL_TICKET_GID    group of the ticket socket (the gateway's), mode 0660
//   GAS_BROKER_PROXY_SOCKET, GAS_BROKER_UID
//                            the broker checks every ticket's purpose (required in
//                            production) and every person token's root lease (always)
//   CREDENTIAL_PROXY_PORT    the git hop's loopback port (default: any free one)
//   CREDENTIAL_PERSON_STORE  the person token store, a file in a directory only
//                            this account may open (required with person servers)
//   CREDENTIAL_SIGNIN_SOCK   the sign-in socket (default: a fresh one in tmpdir)
//   CREDENTIAL_SIGNIN_GID    its group (the desk users'), mode 0660
//   GAS_PEERCRED_BIN         the SO_PEERCRED helper (shared/peercred.js); else one
//                            is built, which needs a C compiler
// GAS_LAYOUT=system (the default) also refuses a key, catalog, code or socket
// directory another account could change, and a ticket group with anyone in
// it but the gateway's account (shared/gas_layout.js).

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { GITHUB_CREDENTIAL_HANDLE } from "../shared/effect_grant.js";
import { startCredentialProxy } from "../shared/credential_proxy.js";
import { defaultCatalogPath, githubCatalogDest, loadCatalogFile } from "../shared/catalog.js";
import { isProduction, loadPinnedCatalog } from "../shared/gas_profile.js";
import { credentialProxyLayoutProblems, enforceLayout } from "../shared/gas_layout.js";
import { GithubAppMinter, PULL_REQUESTS_WRITE, readGithubAppConfig, scrubStandingGithubEnv } from "../shared/github_app_token.js";
import { catalogGrantsPullRequests } from "../shared/pull_request.js";
import { peercredHelper, readPeerCred } from "../shared/peercred.js";
import { personServersFromEnv } from "../shared/person_auth.js";
import { PersonSignin, PersonTokenStore } from "../shared/person_signin.js";
import { DeskSecrets } from "../shared/desk_secrets.js";
import { brokerCheckerFromEnv } from "../broker/client.js";

const fail = (msg, code = 1) => {
  console.error(`credential proxy: ${msg}`);
  process.exit(code);
};

const gatewayUid = String(process.env.GATEWAY_UID || "").trim();
const ownUid = typeof process.getuid === "function" ? process.getuid() : null;
if (gatewayUid && ownUid === Number(gatewayUid)) fail("refusing to run as the gateway's uid", 2);

let broker;
try {
  broker = brokerCheckerFromEnv(process.env, { production: isProduction(process.env) });
} catch (e) {
  fail(e.message);
}

try {
  enforceLayout({
    component: "credential-proxy",
    checks: credentialProxyLayoutProblems,
    exposes: "change GAS code and read the GitHub App key or people's tokens",
  });
} catch (e) {
  console.error(e.message);
  process.exit(2);
}

let personServers;
try {
  personServers = personServersFromEnv(process.env);
} catch (e) {
  fail(e.message);
}

const deskSecrets = String(process.env.CREDENTIAL_DESK_SECRETS || "").trim() === "on";
const appNamed = ["GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY_FILE"].some((k) => String(process.env[k] || "").trim());
scrubStandingGithubEnv(process.env);
let minter = null;
let minted = null;
if (appNamed || (!personServers.length && !deskSecrets)) {
  const app = readGithubAppConfig(process.env);
  if (!app.ok) fail("github_app_config");
  let dest;
  let pullRequests = false;
  try {
    const path = process.env.CATALOG_PATH || defaultCatalogPath();
    const catalog = loadPinnedCatalog(process.env, { path, log: (...a) => console.error("credential proxy:", ...a) });
    if (!catalog) throw new Error("catalog did not load");
    dest = githubCatalogDest(catalog);
    pullRequests = catalogGrantsPullRequests(catalog);
  } catch {
    fail("catalog");
  }
  if (!dest.ok) fail(dest.reason);
  minter = new GithubAppMinter({
    appId: app.appId,
    installationId: app.installationId,
    privateKey: app.privateKey,
    repositoryId: dest.repository_id,
    catalogRepo: dest.repo,
  });
  minted = await minter.mint();
  if (!minted.ok) fail(minted.detail ? `${minted.reason}: GitHub answered ${minted.detail}` : minted.reason);
  if (pullRequests) {
    // Pushes still work without it, so this warns rather than refusing to start.
    const perms = await minter.missingPermissions(PULL_REQUESTS_WRITE);
    if (!perms.ok) console.error(`credential proxy: could not read the GitHub App installation's permissions (${perms.reason})`);
    else if (perms.missing.length) {
      console.error(
        `credential proxy: the catalog grants pull requests, but the GitHub App installation lacks ${perms.missing.join(", ")}: ` +
          "open_pull_request will fail until the App asks for it and the installation accepts it",
      );
    }
  }
}

let person = null;
if (personServers.length || deskSecrets) {
  if (!broker) console.error("credential proxy: no GAS_BROKER_PROXY_SOCKET, so no person token or desk header is handed out");
  let store;
  try {
    store = new PersonTokenStore(process.env.CREDENTIAL_PERSON_STORE);
  } catch (e) {
    fail(e.message);
  }
  let bin = null;
  if (process.platform === "linux") {
    try {
      const pinned = String(process.env.GAS_PEERCRED_BIN || "").trim();
      bin = peercredHelper(process.env, pinned ? undefined : mkdtempSync(join(tmpdir(), "gas-cred-peercred-")));
    } catch (e) {
      fail(`the sign-in socket cannot read who asks: ${e.message}`);
    }
  }
  const log = (m) => console.error(m);
  const signinGid = String(process.env.CREDENTIAL_SIGNIN_GID || "").trim();
  person = {
    signin: personServers.length ? new PersonSignin({ servers: personServers, store, broker, log }) : null,
    desk: deskSecrets ? new DeskSecrets({ store, broker, log }) : null,
    sockPath: String(process.env.CREDENTIAL_SIGNIN_SOCK || "").trim() || null,
    sockGid: signinGid === "" ? null : Number(signinGid),
    peerOf: (socket) => {
      const peer = readPeerCred(socket, bin);
      return peer && !peer.skipped ? peer : null;
    },
    ownUid,
    gatewayUid: gatewayUid === "" ? null : Number(gatewayUid),
    log,
  };
}

const ticketGid = String(process.env.CREDENTIAL_TICKET_GID || "").trim();
const port = String(process.env.CREDENTIAL_PROXY_PORT || "").trim();
let proxy;
try {
  proxy = await startCredentialProxy({
    secret: minted?.token ?? null,
    handle: GITHUB_CREDENTIAL_HANDLE,
    minter,
    broker,
    port: port === "" ? 0 : Number(port),
    ticketSockPath: String(process.env.CREDENTIAL_TICKET_SOCK || "").trim() || null,
    ticketSockGid: ticketGid === "" ? null : Number(ticketGid),
    person,
  });
} catch (e) {
  fail(e.message);
}
if (proxy.url) console.log(`PROXY_READY ${proxy.url}`);
console.log(`TICKET_SOCK ${proxy.ticketSock}`);
if (proxy.signinSock) {
  const what = [...personServers.map((s) => s.name), ...(deskSecrets ? ["desk servers"] : [])];
  console.log(`SIGNIN_SOCK ${proxy.signinSock} (${what.join(", ")})`);
}
