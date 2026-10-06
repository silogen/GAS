// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { GITHUB_CREDENTIAL_HANDLE } from "../../../shared/effect_grant.js";
import {
  CredentialVault,
  TEST_TICKET,
  issueTicketHttp,
  resolveApplyTicket,
  startCredentialProxy,
  swapAuthHeader,
} from "../../../shared/credential_proxy.js";

test("vault issues tickets that are not the secret; redeem stays in the vault", () => {
  const vault = new CredentialVault();
  assert.equal(vault.put("cred://github", "ghp_standing").ok, true);
  assert.equal(vault.put("ghp_standing", "ghp_standing").ok, false);
  assert.equal(vault.put("cred://github", "tkt_nope").ok, false);
  const issued = vault.issueTicket("cred://github");
  assert.equal(issued.ok, true);
  assert.match(issued.ticket, /^tkt_/);
  assert.notEqual(issued.ticket, "ghp_standing");
  const redeemed = vault.redeem(issued.ticket);
  assert.equal(redeemed.ok, true);
  assert.equal(redeemed.secret, "ghp_standing");
  assert.equal(vault.issueTicket("cred://other").ok, false);
});

test("swapAuthHeader rewrites Basic ticket to the standing secret", () => {
  const vault = new CredentialVault();
  vault.put(GITHUB_CREDENTIAL_HANDLE, "ghp_standing");
  const issued = vault.issueTicket(GITHUB_CREDENTIAL_HANDLE);
  const basic = `Basic ${Buffer.from(`x-access-token:${issued.ticket}`).toString("base64")}`;
  const swapped = swapAuthHeader(basic, vault);
  assert.equal(swapped, `Basic ${Buffer.from("x-access-token:ghp_standing").toString("base64")}`);
  const junk = `Basic ${Buffer.from("not-a-ticket:not-a-secret").toString("base64")}`;
  assert.equal(swapAuthHeader(junk, vault), null);
});

test("credential proxy issues tickets over HTTP and never returns the PAT", async () => {
  const proxy = await startCredentialProxy({ secret: "ghp_standing" });
  try {
    const issued = await issueTicketHttp(proxy.url, GITHUB_CREDENTIAL_HANDLE);
    assert.equal(issued.ok, true);
    assert.match(issued.ticket, /^tkt_/);
    assert.equal(JSON.stringify(issued).includes("ghp_standing"), false);
    const bad = await issueTicketHttp(proxy.url, "cred://evil");
    assert.equal(bad.ok, false);
  } finally {
    await proxy.close();
  }
});

test("HTTP proxy swaps ticket Authorization; origin sees PAT, caller does not", async () => {
  const seen = [];
  const origin = http.createServer((req, res) => {
    seen.push(req.headers.authorization || "");
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("ok");
  });
  await new Promise((resolve) => origin.listen(0, "127.0.0.1", resolve));
  const originPort = origin.address().port;
  const proxy = await startCredentialProxy({ secret: "ghp_standing" });
  try {
    const issued = await issueTicketHttp(proxy.url, GITHUB_CREDENTIAL_HANDLE);
    const proxyPort = new URL(proxy.url).port;
    const auth = `Basic ${Buffer.from(`x-access-token:${issued.ticket}`).toString("base64")}`;
    await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port: proxyPort,
          path: `http://127.0.0.1:${originPort}/info/refs`,
          method: "GET",
          headers: { authorization: auth, host: `127.0.0.1:${originPort}` },
        },
        (res) => {
          res.resume();
          res.on("end", resolve);
        },
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(seen.length, 1);
    assert.equal(
      seen[0],
      `Basic ${Buffer.from("x-access-token:ghp_standing").toString("base64")}`,
    );
    assert.equal(seen[0].includes(issued.ticket), false);
  } finally {
    await proxy.close();
    await new Promise((resolve) => origin.close(resolve));
  }
});

test("resolveApplyTicket ignores GITHUB_PAT and requires a proxy unless test seam", async () => {
  const env = { GITHUB_PAT: "ghp_standing" };
  const none = await resolveApplyTicket(GITHUB_CREDENTIAL_HANDLE, env);
  assert.equal(none.ok, false);
  assert.equal(none.reason, "no_proxy");
  const seam = await resolveApplyTicket(GITHUB_CREDENTIAL_HANDLE, env, { testSeam: true });
  assert.equal(seam.ticket, TEST_TICKET);
  assert.notEqual(seam.ticket, "ghp_standing");
});
