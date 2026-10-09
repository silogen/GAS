#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing credential proxy. Reads the standing secret from this
// process env, then drops it from process.env so later code in this file
// cannot print it. Gateway processes talk only in handles and tickets.

import { GITHUB_CREDENTIAL_HANDLE } from "../shared/effect_grant.js";
import { startCredentialProxy } from "../shared/credential_proxy.js";

const secret = String(process.env.GITHUB_PAT || process.env.EGRESS_GITHUB_TOKEN || "").trim();
delete process.env.GITHUB_PAT;
delete process.env.EGRESS_GITHUB_TOKEN;
delete process.env.GITHUB_TOKEN;
delete process.env.GH_TOKEN;

if (!secret) {
  console.error("credential proxy: no standing secret");
  process.exit(1);
}

const proxy = await startCredentialProxy({
  secret,
  handle: GITHUB_CREDENTIAL_HANDLE,
});
console.log(`PROXY_READY ${proxy.url}`);
console.log(`TICKET_SOCK ${proxy.ticketSock}`);
