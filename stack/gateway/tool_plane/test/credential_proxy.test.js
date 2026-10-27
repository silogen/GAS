// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { GITHUB_CREDENTIAL_HANDLE } from "../../../shared/effect_grant.js";
import {
  CredentialVault,
  INVALIDATE_INSTALLATION_TOKEN_PATH,
  PROXY_TLS_HOST,
  TEST_TICKET,
  invalidateInstallationTokenHttp,
  isProxyTlsHost,
  issueTicketHttp,
  resolveApplyTicket,
  revokeTicketHttp,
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

test("ticket is a bearer for its TTL; redeem does not authenticate the git child", () => {
  const vault = new CredentialVault({ ttlMs: 60_000 });
  vault.put(GITHUB_CREDENTIAL_HANDLE, "ghp_standing");
  const issued = vault.issueTicket(GITHUB_CREDENTIAL_HANDLE);
  assert.equal(vault.redeem(issued.ticket).ok, true);
  assert.equal(vault.redeem(issued.ticket).ok, true);
  vault.revoke(issued.ticket);
  assert.equal(vault.redeem(issued.ticket).ok, false);
  assert.equal(vault.redeem(issued.ticket).reason, "unknown_ticket");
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

test("PROXY_TLS_HOST is a compile-time github.com with no env override", () => {
  assert.equal(PROXY_TLS_HOST, "github.com");
  process.env.GATEWAY_PROXY_TLS_HOST = "evil.example";
  process.env.CREDENTIAL_PROXY_ALLOW = "evil.example";
  try {
    assert.equal(isProxyTlsHost("github.com"), true);
    assert.equal(isProxyTlsHost("evil.example"), false);
    assert.equal(isProxyTlsHost("www.github.com"), false);
    const src = readFileSync(new URL("../../../shared/credential_proxy.js", import.meta.url), "utf8");
    assert.match(src, /export const PROXY_TLS_HOST = "github.com"/);
    assert.doesNotMatch(src, /GATEWAY_PROXY_TLS|ALLOWED_HOST|PROXY_ALLOW|TLS_HOST_OVERRIDE/);
    const serverSrc = readFileSync(new URL("../../../scripts/credential_proxy_server.mjs", import.meta.url), "utf8");
    assert.doesNotMatch(serverSrc, /lookup|ALLOWED_HOST|PROXY_ALLOW|pipeUpstream/);
    assert.doesNotMatch(serverSrc, /process\.env\.GITHUB_PAT/);
    assert.match(serverSrc, /readGithubAppConfig/);
    assert.match(serverSrc, /No GITHUB_PAT fallback/);
  } finally {
    delete process.env.GATEWAY_PROXY_TLS_HOST;
    delete process.env.CREDENTIAL_PROXY_ALLOW;
  }
});

test("unix socket mints tickets; TCP /ticket does not", async () => {
  const proxy = await startCredentialProxy({ secret: "ghp_standing" });
  try {
    const tcp = await issueTicketHttp(proxy.url, GITHUB_CREDENTIAL_HANDLE);
    assert.equal(tcp.ok, false);
    assert.equal(tcp.reason, "gateway_only");
    const body = JSON.stringify({ handle: GITHUB_CREDENTIAL_HANDLE });
    const tcpStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port: new URL(proxy.url).port,
          path: "/ticket",
          method: "POST",
          headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
        },
        (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode));
        },
      );
      req.on("error", reject);
      req.end(body);
    });
    assert.equal(tcpStatus, 403);
    const issued = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE);
    assert.equal(issued.ok, true);
    assert.match(issued.ticket, /^tkt_/);
    assert.equal(JSON.stringify(issued).includes("ghp_standing"), false);
    const bad = await issueTicketHttp(proxy.ticketSock, "cred://evil");
    assert.equal(bad.ok, false);
  } finally {
    await proxy.close();
  }
});

test("a fixed ticket socket is 0660 to the gateway's group, or 0600 without one", { skip: process.platform === "win32" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-cred-test-"));
  const path = join(dir, "ticket.sock");
  try {
    const shared = await startCredentialProxy({ secret: "ghp_standing", ticketSockPath: path, ticketSockGid: process.getgid() });
    try {
      assert.equal(shared.ticketSock, path);
      const st = statSync(path);
      assert.equal(st.mode & 0o777, 0o660);
      assert.equal(st.gid, process.getgid());
      assert.equal((await issueTicketHttp(path, GITHUB_CREDENTIAL_HANDLE)).ok, true);
    } finally {
      await shared.close();
    }
    const own = await startCredentialProxy({ secret: "ghp_standing", ticketSockPath: path });
    try {
      assert.equal(statSync(path).mode & 0o777, 0o600);
    } finally {
      await own.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a ticket socket this account cannot give its group refuses to start", { skip: process.platform === "win32" || process.getuid?.() === 0 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-cred-test-"));
  const notMine = Math.max(process.getgid(), ...process.getgroups()) + 4242;
  try {
    await assert.rejects(
      startCredentialProxy({ secret: "ghp_standing", ticketSockPath: join(dir, "ticket.sock"), ticketSockGid: notMine }),
      /ticket socket .*ticket\.sock: EPERM/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the Halo check's proxy swaps a ticket for its made-up token and never reaches GitHub", { skip: process.platform === "win32" }, async () => {
  const { startCheckProxy } = await import("../../../scripts/credential_proxy_check_server.mjs");
  const dir = mkdtempSync(join(tmpdir(), "gas-cred-check-"));
  const proxy = await startCheckProxy({ CREDENTIAL_TICKET_SOCK: join(dir, "ticket.sock"), CREDENTIAL_TICKET_GID: String(process.getgid()) });
  try {
    const issued = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE);
    assert.equal(issued.ok, true);
    const path = "/tls/github.com/check/check.git/info/refs?service=git-receive-pack";
    assert.equal(await proxyHop(proxy, issued.ticket, path), 200);
    assert.equal(await proxyHop(proxy, "tkt_made_up", path), 401);
    const anonymous = await new Promise((resolve, reject) => {
      http.get({ hostname: "127.0.0.1", port: new URL(proxy.url).port, path }, (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      }).on("error", reject);
    });
    assert.equal(anonymous, 401);
  } finally {
    await proxy.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

async function proxyHop(proxy, ticket, path) {
  const auth = `Basic ${Buffer.from(`x-access-token:${ticket}`).toString("base64")}`;
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: new URL(proxy.url).port,
        path,
        method: "GET",
        headers: { authorization: auth },
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      },
    );
    req.on("error", reject);
    req.end();
  });
}

test("handleProxy forwards github.com and refuses another host on the same /tls/ path", async () => {
  const seen = [];
  const proxy = await startCredentialProxy({
    secret: "ghp_standing",
    pipeUpstream: (req, res, spec) => {
      seen.push(spec);
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    },
  });
  try {
    const issued = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE);
    assert.equal(await proxyHop(proxy, issued.ticket, "/tls/evil.test/info/refs"), 403);
    assert.equal(seen.length, 0);
    assert.equal(await proxyHop(proxy, issued.ticket, "/tls/github.com/info/refs"), 200);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].hostname, "github.com");
    assert.equal(seen[0].port, 443);
    assert.equal(
      seen[0].headers.authorization,
      `Basic ${Buffer.from("x-access-token:ghp_standing").toString("base64")}`,
    );
    assert.equal(await proxyHop(proxy, issued.ticket, "http://127.0.0.1:9/info/refs"), 404);
    assert.equal(seen.length, 1);
  } finally {
    await proxy.close();
  }
});

test("same bearer ticket swaps on two github.com hops until revoke", async () => {
  const seen = [];
  const proxy = await startCredentialProxy({
    secret: "ghp_standing",
    pipeUpstream: (req, res, spec) => {
      seen.push(spec.hostname);
      res.writeHead(200);
      res.end("ok");
    },
  });
  try {
    const issued = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE);
    assert.equal(await proxyHop(proxy, issued.ticket, "/tls/github.com/info/refs"), 200);
    assert.equal(await proxyHop(proxy, issued.ticket, "/tls/github.com/git-upload-pack"), 200);
    await revokeTicketHttp(proxy.ticketSock, issued.ticket);
    assert.equal(await proxyHop(proxy, issued.ticket, "/tls/github.com/info/refs"), 401);
    assert.deepEqual(seen, ["github.com", "github.com"]);
  } finally {
    await proxy.close();
  }
});

test("tickets follow a reminted handle secret", () => {
  const vault = new CredentialVault();
  vault.put(GITHUB_CREDENTIAL_HANDLE, "tok1");
  const issued = vault.issueTicket(GITHUB_CREDENTIAL_HANDLE);
  assert.equal(vault.redeem(issued.ticket).secret, "tok1");
  vault.put(GITHUB_CREDENTIAL_HANDLE, "tok2");
  assert.equal(vault.redeem(issued.ticket).secret, "tok2");
});

test("invalidate-installation-token is absent without a minter", async () => {
  const proxy = await startCredentialProxy({ secret: "tok" });
  try {
    const out = await invalidateInstallationTokenHttp(proxy.ticketSock);
    assert.equal(out.ok, false);
  } finally {
    await proxy.close();
  }
});

test("invalidate-installation-token does not return the secret", async () => {
  const proxy = await startCredentialProxy({
    secret: "ghs_standing",
    minter: {
      invalidate: async () => ({ ok: true, reason: null }),
    },
  });
  try {
    const out = await invalidateInstallationTokenHttp(proxy.ticketSock);
    assert.equal(out.ok, true);
    assert.equal(JSON.stringify(out).includes("ghs_standing"), false);
    assert.equal(INVALIDATE_INSTALLATION_TOKEN_PATH, "/invalidate-installation-token");
  } finally {
    await proxy.close();
  }
});

test("resolveApplyTicket ignores GITHUB_PAT and requires a ticket sock unless test seam", async () => {
  const env = { GITHUB_PAT: "ghp_standing" };
  const none = await resolveApplyTicket(GITHUB_CREDENTIAL_HANDLE, env);
  assert.equal(none.ok, false);
  assert.equal(none.reason, "no_proxy");
  const httpOnly = await resolveApplyTicket(GITHUB_CREDENTIAL_HANDLE, {
    ...env,
    GATEWAY_CREDENTIAL_PROXY: "http://127.0.0.1:9",
  });
  assert.equal(httpOnly.ok, false);
  assert.equal(httpOnly.reason, "no_ticket_sock");
  const seam = await resolveApplyTicket(GITHUB_CREDENTIAL_HANDLE, env, { testSeam: true });
  assert.equal(seam.ticket, TEST_TICKET);
  assert.notEqual(seam.ticket, "ghp_standing");
});
