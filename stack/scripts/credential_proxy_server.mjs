#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing credential proxy. Mints a GitHub App installation token
// scoped with repository_ids and contents:write to the catalog dest, pins
// the 201 repositories[] + permissions, then drops the App private key from
// process.env (heap and /proc environ remain). No GITHUB_PAT fallback:
// missing App material exits before listen. Gateway processes talk only in
// handles and tickets.

import { GITHUB_CREDENTIAL_HANDLE } from "../shared/effect_grant.js";
import { startCredentialProxy } from "../shared/credential_proxy.js";
import { defaultCatalogPath, githubCatalogDest, loadCatalogFile } from "../shared/catalog.js";
import { GithubAppMinter, readGithubAppConfig, scrubStandingGithubEnv } from "../shared/github_app_token.js";

scrubStandingGithubEnv(process.env);

const app = readGithubAppConfig(process.env);
if (!app.ok) {
  console.error("credential proxy: github_app_config");
  process.exit(1);
}

let dest;
try {
  const catalog = loadCatalogFile(process.env.CATALOG_PATH || defaultCatalogPath());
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

const proxy = await startCredentialProxy({
  secret: minted.token,
  handle: GITHUB_CREDENTIAL_HANDLE,
  minter,
});
console.log(`PROXY_READY ${proxy.url}`);
console.log(`TICKET_SOCK ${proxy.ticketSock}`);
