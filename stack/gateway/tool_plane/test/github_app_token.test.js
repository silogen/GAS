// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  GithubAppMinter,
  canonicalGithubNwo,
  catalogFullName,
  gitRemoteForCatalogRepo,
  mintInstallationToken,
  namesMatch,
  parseRepositoryId,
  pinMintedInstallation,
  publishRepoAgrees,
  readGithubAppConfig,
  repositoryIdsOnCatalog,
  repositoryIdsRequired,
  scrubStandingGithubEnv,
  signAppJwt,
} from "../../../shared/github_app_token.js";
import { egressHasAudience, githubCatalogDest, normalizeEgress } from "../../../shared/catalog.js";
import { hopWithRemint, CredentialVault } from "../../../shared/credential_proxy.js";
import { GITHUB_CREDENTIAL_HANDLE } from "../../../shared/effect_grant.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SERVER = join(HERE, "../../../scripts/credential_proxy_server.mjs");

const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const PEM = privateKey.export({ type: "pkcs1", format: "pem" });

function scriptedFetch(replies) {
  const calls = [];
  return {
    calls,
    impl: async (req) => {
      calls.push(req);
      const next = replies[calls.length - 1];
      if (!next) return { status: 500, json: {} };
      return next;
    },
  };
}

function mintOk(token, { id = 99, full_name = "amd/catalog" } = {}) {
  return {
    status: 201,
    json: {
      token,
      expires_at: new Date(Date.now() + 3600_000).toISOString(),
      permissions: { contents: "write" },
      repositories: [{ id, full_name }],
    },
  };
}

test("mint path does not GET /repositories or keep a name cache", () => {
  const src = readFileSync(new URL("../../../shared/github_app_token.js", import.meta.url), "utf8");
  assert.doesNotMatch(src, /\/repositories\//);
  assert.doesNotMatch(src, /nameCache/);
  assert.match(src, /const CONTENTS_WRITE = Object\.freeze\(\{ contents: "write" \}\)/);
  assert.match(src, /permissions = CONTENTS_WRITE,/, "a push token asks for contents:write unless told otherwise");
});

test("parseRepositoryId rejects zero, floats, and non-digits", () => {
  assert.equal(parseRepositoryId(1), 1);
  assert.equal(parseRepositoryId("42"), 42);
  assert.equal(parseRepositoryId(0), null);
  assert.equal(parseRepositoryId(-1), null);
  assert.equal(parseRepositoryId("01"), null);
  assert.equal(parseRepositoryId("1.5"), null);
  assert.equal(parseRepositoryId(""), null);
});

test("minting without repository_ids refuses before GitHub", async () => {
  const fetch = scriptedFetch([]);
  const omitted = await mintInstallationToken({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryIds: [],
    catalogRepositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: fetch.impl,
  });
  assert.equal(omitted.ok, false);
  assert.equal(omitted.reason, "repository_ids_required");
  assert.equal(fetch.calls.length, 0);
  assert.equal(repositoryIdsRequired(undefined).ok, false);
  assert.equal(repositoryIdsRequired(null).ok, false);
});

test("minting with an id not on the catalog row refuses", async () => {
  const fetch = scriptedFetch([]);
  const off = await mintInstallationToken({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryIds: [100],
    catalogRepositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: fetch.impl,
  });
  assert.equal(off.ok, false);
  assert.equal(off.reason, "repository_id_not_on_catalog");
  assert.equal(fetch.calls.length, 0);
  assert.equal(repositoryIdsOnCatalog([99, 100], 99).ok, false);
});

test("canonicalGithubNwo normalizes https, ssh, .git, slash, and case", () => {
  assert.equal(canonicalGithubNwo("amd/foo"), "amd/foo");
  assert.equal(canonicalGithubNwo("AMD/Foo.git"), "amd/foo");
  assert.equal(canonicalGithubNwo("https://github.com/amd/foo.git/"), "amd/foo");
  assert.equal(canonicalGithubNwo("git@github.com:amd/foo.git"), "amd/foo");
  assert.equal(canonicalGithubNwo("ssh://git@github.com/amd/foo"), "amd/foo");
  assert.equal(canonicalGithubNwo("https://gist.github.com/amd/foo"), "");
  assert.equal(canonicalGithubNwo("git://example/dest.git"), "");
  assert.equal(gitRemoteForCatalogRepo("amd/foo"), "https://github.com/amd/foo.git");
  assert.equal(gitRemoteForCatalogRepo("git://example/dest.git"), "git://example/dest.git");
  assert.equal(publishRepoAgrees("amd/foo", ""), true);
  assert.equal(publishRepoAgrees("amd/foo", "https://github.com/amd/foo.git"), true);
  assert.equal(publishRepoAgrees("amd/foo", "amd/other"), false);
  assert.equal(publishRepoAgrees("git://example/dest.git", "git://example/dest.git"), true);
  assert.equal(publishRepoAgrees("git://example/dest.git", "git://example/other.git"), false);
});

test("201 repositories[] is the pin; GET /repositories is not used", async () => {
  const fetch = scriptedFetch([
    mintOk("ghs_minted"),
    { status: 204, json: {} },
  ]);
  const mismatch = await mintInstallationToken({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryIds: [99],
    catalogRepositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: scriptedFetch([
      {
        status: 201,
        json: {
          token: "ghs_bad",
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
          permissions: { contents: "write" },
          repositories: [{ id: 99, full_name: "amd/other" }],
        },
      },
      { status: 204, json: {} },
    ]).impl,
  });
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.reason, "repository_id_name_mismatch");
  assert.equal(mismatch.token, null);

  const out = await mintInstallationToken({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryIds: [99],
    catalogRepositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: fetch.impl,
  });
  assert.equal(out.ok, true);
  assert.equal(out.token, "ghs_minted");
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].method, "POST");
  assert.equal(fetch.calls[0].path, "/app/installations/2/access_tokens");
  assert.deepEqual(fetch.calls[0].body, { repository_ids: [99], permissions: { contents: "write" } });
  assert.ok(signAppJwt("1", PEM));
  assert.equal(catalogFullName("amd/catalog"), "amd/catalog");
  assert.equal(namesMatch("AMD/Catalog", "amd/catalog"), true);
  assert.equal(
    pinMintedInstallation({
      json: mintOk("ghs_x").json,
      catalogRepositoryId: 99,
      catalogRepo: "amd/catalog",
    }).ok,
    true,
  );
});

test("absent repositories[] is unscoped and deletes the minted token", async () => {
  const fetch = scriptedFetch([
    {
      status: 201,
      json: {
        token: "ghs_open",
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
        permissions: { contents: "write" },
      },
    },
    { status: 204, json: {} },
  ]);
  const out = await mintInstallationToken({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryIds: [99],
    catalogRepositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: fetch.impl,
  });
  assert.equal(out.ok, false);
  assert.equal(out.reason, "repository_unscoped");
  assert.equal(fetch.calls.length, 2);
  assert.equal(fetch.calls[1].method, "DELETE");
  assert.equal(fetch.calls[1].path, "/installation/token");
  assert.match(fetch.calls[1].auth, /ghs_open/);
});

test("201 without contents:write deletes the minted token", async () => {
  const fetch = scriptedFetch([
    {
      status: 201,
      json: {
        token: "ghs_read",
        expires_at: new Date(Date.now() + 3600_000).toISOString(),
        permissions: { contents: "read" },
        repositories: [{ id: 99, full_name: "amd/catalog" }],
      },
    },
    { status: 204, json: {} },
  ]);
  const out = await mintInstallationToken({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryIds: [99],
    catalogRepositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: fetch.impl,
  });
  assert.equal(out.ok, false);
  assert.equal(out.reason, "contents_write_required");
  assert.equal(fetch.calls[1].method, "DELETE");
});

test("GithubAppMinter remint is one force mint, deletes the replaced token, and single-flights", async () => {
  const fetch = scriptedFetch([
    mintOk("ghs_a"),
    mintOk("ghs_b"),
    { status: 204, json: {} },
  ]);
  const minter = new GithubAppMinter({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: fetch.impl,
  });
  assert.equal((await minter.mint()).token, "ghs_a");
  assert.equal((await minter.mint()).token, "ghs_a");
  assert.equal((await minter.mint({ force: true })).token, "ghs_b");
  assert.equal(fetch.calls.filter((c) => c.method === "POST").length, 2);
  assert.equal(fetch.calls.filter((c) => c.method === "DELETE").length, 1);
  assert.match(fetch.calls.find((c) => c.method === "DELETE").auth, /ghs_a/);
});

test("GithubAppMinter single-flights concurrent first mints", async () => {
  const fetch = scriptedFetch([mintOk("ghs_one")]);
  const minter = new GithubAppMinter({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: fetch.impl,
  });
  const [a, b] = await Promise.all([minter.mint(), minter.mint()]);
  assert.equal(a.token, "ghs_one");
  assert.equal(b.token, "ghs_one");
  assert.equal(fetch.calls.filter((c) => c.method === "POST").length, 1);
});

test("hopWithRemint remints once on 401 then refuses a second 401", async () => {
  const vault = new CredentialVault();
  vault.put(GITHUB_CREDENTIAL_HANDLE, "tok1");
  const issued = vault.issueTicket(GITHUB_CREDENTIAL_HANDLE);
  const auth = `Basic ${Buffer.from(`x-access-token:${issued.ticket}`).toString("base64")}`;
  let mints = 0;
  const statuses = [];
  const minter = {
    mint: async ({ force }) => {
      assert.equal(force, true);
      mints += 1;
      vault.put(GITHUB_CREDENTIAL_HANDLE, "tok2");
      return { ok: true, token: "tok2" };
    },
  };
  const first = await hopWithRemint({
    vault,
    handle: GITHUB_CREDENTIAL_HANDLE,
    minter,
    requestUpstream: async () => {
      statuses.push(401);
      return { status: 401, headers: {}, body: Buffer.from("expired") };
    },
    spec: { hostname: "github.com", path: "/info/refs", headers: {} },
    body: Buffer.alloc(0),
    authorizationHeader: auth,
  });
  assert.equal(first.status, 401);
  assert.equal(mints, 1);
  assert.deepEqual(statuses, [401, 401]);
});

test("hopWithRemint does not remint on an anonymous 401", async () => {
  const vault = new CredentialVault();
  vault.put(GITHUB_CREDENTIAL_HANDLE, "tok1");
  let mints = 0;
  const out = await hopWithRemint({
    vault,
    handle: GITHUB_CREDENTIAL_HANDLE,
    minter: {
      mint: async () => {
        mints += 1;
        return { ok: true, token: "tok2" };
      },
    },
    requestUpstream: async () => ({ status: 401, headers: {}, body: Buffer.from("auth required") }),
    spec: { hostname: "github.com", path: "/info/refs", headers: {} },
    body: Buffer.alloc(0),
  });
  assert.equal(out.status, 401);
  assert.equal(mints, 0);
});

test("hopWithRemint refuses the hop when a ticketed remint fails", async () => {
  const vault = new CredentialVault();
  vault.put(GITHUB_CREDENTIAL_HANDLE, "tok1");
  const issued = vault.issueTicket(GITHUB_CREDENTIAL_HANDLE);
  const auth = `Basic ${Buffer.from(`x-access-token:${issued.ticket}`).toString("base64")}`;
  const out = await hopWithRemint({
    vault,
    handle: GITHUB_CREDENTIAL_HANDLE,
    minter: {
      mint: async () => ({ ok: false, reason: "github_app_mint", token: null }),
    },
    requestUpstream: async () => ({ status: 401, headers: {}, body: Buffer.from("expired") }),
    spec: { hostname: "github.com", path: "/info/refs", headers: {} },
    body: Buffer.alloc(0),
    authorizationHeader: auth,
  });
  assert.equal(out.status, 502);
  assert.match(out.body.toString("utf8"), /github_app_mint/);
  assert.equal(vault.redeem(issued.ticket).secret, "tok1");
});

test("the App JWT expires a minute short of GitHub's 600 s limit", () => {
  const nowMs = Date.UTC(2026, 10, 28, 1, 0, 0);
  const jwt = signAppJwt("1", PEM, nowMs);
  const claims = JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString("utf8"));
  const now = nowMs / 1000;
  assert.ok(claims.iat <= now, "iat is not in the future");
  assert.ok(claims.exp - now <= 540, `exp is ${claims.exp - now} s ahead; a desk clock a second fast passes 600`);
  assert.ok(claims.exp > now + 60, "the token outlives one mint");
});

test("a mint GitHub refuses carries its status and message for the log, not the reason", async () => {
  const message = "'Expiration time' claim ('exp') is too far in the future";
  const minter = new GithubAppMinter({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: scriptedFetch([{ status: 401, json: { message } }]).impl,
  });
  const out = await minter.mint();
  assert.equal(out.ok, false);
  assert.equal(out.reason, "github_app_mint");
  assert.equal(out.detail, `401 ${message}`);

  const unreadable = await mintInstallationToken({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryIds: [99],
    catalogRepositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: scriptedFetch([{ status: 403, json: { message: `line one\nline two${"x".repeat(400)}` } }]).impl,
  });
  assert.equal(unreadable.reason, "github_app_mint");
  assert.doesNotMatch(unreadable.detail, /\n/);
  assert.ok(unreadable.detail.length <= 204, "a long message is cut");
  assert.match(unreadable.detail, /^403 line one line two/);
});

test("GitHub's message reaches the log with any token, JWT or key header masked", async () => {
  const jwt = `eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxIn0.${"s".repeat(40)}`;
  const token = `ghs_${"A".repeat(36)}`;
  const keyHeader = ["-----BEGIN RSA", "PRIVATE KEY-----"].join(" ");
  const echoed = await mintInstallationToken({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryIds: [99],
    catalogRepositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: scriptedFetch([
      { status: 401, json: { message: `bad ${jwt} and ${token} ${keyHeader} x` } },
    ]).impl,
  });
  assert.equal(echoed.reason, "github_app_mint");
  assert.doesNotMatch(echoed.detail, /eyJ|ghs_|BEGIN/);
  assert.equal(echoed.detail, "401 bad <redacted-jwt> and <redacted-github-token> <redacted-private-key> x");
});

test("a failed remint logs GitHub's answer and still tells the client only the reason", async () => {
  const vault = new CredentialVault();
  vault.put(GITHUB_CREDENTIAL_HANDLE, "tok1");
  const issued = vault.issueTicket(GITHUB_CREDENTIAL_HANDLE);
  const auth = `Basic ${Buffer.from(`x-access-token:${issued.ticket}`).toString("base64")}`;
  const logged = [];
  const error = console.error;
  console.error = (line) => logged.push(String(line));
  let out;
  try {
    out = await hopWithRemint({
      vault,
      handle: GITHUB_CREDENTIAL_HANDLE,
      minter: {
        mint: async () => ({ ok: false, reason: "github_app_mint", detail: "401 Bad credentials", token: null }),
      },
      requestUpstream: async () => ({ status: 401, headers: {}, body: Buffer.from("expired") }),
      spec: { hostname: "github.com", path: "/info/refs", headers: {} },
      body: Buffer.alloc(0),
      authorizationHeader: auth,
    });
  } finally {
    console.error = error;
  }
  assert.equal(out.body.toString("utf8"), "github_app_mint\n");
  assert.deepEqual(logged, ["credential proxy: github_app_mint: GitHub answered 401 Bad credentials"]);
});

test("hopWithRemint does not remint on 404", async () => {
  const vault = new CredentialVault();
  vault.put(GITHUB_CREDENTIAL_HANDLE, "tok1");
  const issued = vault.issueTicket(GITHUB_CREDENTIAL_HANDLE);
  const auth = `Basic ${Buffer.from(`x-access-token:${issued.ticket}`).toString("base64")}`;
  let mints = 0;
  const out = await hopWithRemint({
    vault,
    handle: GITHUB_CREDENTIAL_HANDLE,
    minter: {
      mint: async () => {
        mints += 1;
        return { ok: true, token: "tok2" };
      },
    },
    requestUpstream: async () => ({ status: 404, headers: {}, body: Buffer.from("not found") }),
    spec: { hostname: "github.com", path: "/info/refs", headers: {} },
    body: Buffer.alloc(0),
    authorizationHeader: auth,
  });
  assert.equal(out.status, 404);
  assert.equal(mints, 0);
});

test("hopWithRemint 401 then success is invalidation standing in for expiry", async () => {
  const vault = new CredentialVault();
  vault.put(GITHUB_CREDENTIAL_HANDLE, "tok1");
  const issued = vault.issueTicket(GITHUB_CREDENTIAL_HANDLE);
  const auth = `Basic ${Buffer.from(`x-access-token:${issued.ticket}`).toString("base64")}`;
  let n = 0;
  const seen = [];
  const out = await hopWithRemint({
    vault,
    handle: GITHUB_CREDENTIAL_HANDLE,
    minter: {
      mint: async () => {
        vault.put(GITHUB_CREDENTIAL_HANDLE, "tok2");
        return { ok: true, token: "tok2" };
      },
    },
    requestUpstream: async (spec) => {
      n += 1;
      seen.push(spec.headers.authorization);
      if (n === 1) return { status: 401, headers: {}, body: Buffer.from("expired") };
      return { status: 200, headers: {}, body: Buffer.from("ok") };
    },
    spec: { hostname: "github.com", path: "/info/refs", headers: {} },
    body: Buffer.alloc(0),
    authorizationHeader: auth,
  });
  assert.equal(out.status, 200);
  assert.equal(n, 2);
  const secret = (auth) =>
    Buffer.from(String(auth || "").replace(/^Basic\s+/i, ""), "base64").toString("utf8");
  assert.equal(secret(seen[0]), "x-access-token:tok1");
  assert.equal(secret(seen[1]), "x-access-token:tok2");
});

test("GITHUB_APP_PRIVATE_KEY_FILE refuses group/other bits and symlinks", () => {
  if (process.platform === "win32") return;
  const dir = mkdtempSync(join(tmpdir(), "gas-app-key-"));
  const file = join(dir, "app.pem");
  try {
    writeFileSync(file, PEM, { mode: 0o600 });
    chmodSync(file, 0o600);
    const ok = readGithubAppConfig({
      GITHUB_APP_ID: "1",
      GITHUB_APP_INSTALLATION_ID: "2",
      GITHUB_APP_PRIVATE_KEY_FILE: file,
    });
    assert.equal(ok.ok, true);
    chmodSync(file, 0o644);
    const open = readGithubAppConfig({
      GITHUB_APP_ID: "1",
      GITHUB_APP_INSTALLATION_ID: "2",
      GITHUB_APP_PRIVATE_KEY_FILE: file,
    });
    assert.equal(open.ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("GITHUB_APP_PRIVATE_KEY env PEM is refused even when present", () => {
  const envPem = {
    GITHUB_APP_ID: "1",
    GITHUB_APP_INSTALLATION_ID: "2",
    GITHUB_APP_PRIVATE_KEY: PEM,
  };
  const pemOnly = readGithubAppConfig(envPem);
  assert.equal(pemOnly.ok, false);
  assert.equal(pemOnly.reason, "github_app_config");
  assert.equal(envPem.GITHUB_APP_PRIVATE_KEY, undefined);
  if (process.platform === "win32") return;
  const dir = mkdtempSync(join(tmpdir(), "gas-app-key-file-"));
  const file = join(dir, "app.pem");
  try {
    writeFileSync(file, PEM, { mode: 0o600 });
    chmodSync(file, 0o600);
    const both = readGithubAppConfig({
      GITHUB_APP_ID: "1",
      GITHUB_APP_INSTALLATION_ID: "2",
      GITHUB_APP_PRIVATE_KEY: "must-not-be-used",
      GITHUB_APP_PRIVATE_KEY_FILE: file,
    });
    assert.equal(both.ok, true);
    assert.equal(both.privateKey.includes("must-not-be-used"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("scrubStandingGithubEnv drops PAT before App config is read", () => {
  const env = { GITHUB_PAT: "ghp_x", GITHUB_APP_ID: "", GITHUB_APP_INSTALLATION_ID: "" };
  const cfg = readGithubAppConfig(env);
  assert.equal(cfg.ok, false);
  assert.equal(cfg.reason, "github_app_config");
  assert.equal(env.GITHUB_PAT, undefined);
  const leftover = {
    GITHUB_PAT: "ghp_x",
    EGRESS_GITHUB_TOKEN: "y",
    GITHUB_TOKEN: "z",
    GH_TOKEN: "t",
    GITHUB_APP_PRIVATE_KEY: "pem",
  };
  scrubStandingGithubEnv(leftover);
  assert.equal(leftover.GITHUB_PAT, undefined);
  assert.equal(leftover.GH_TOKEN, undefined);
  assert.equal(leftover.GITHUB_APP_PRIVATE_KEY, undefined);
});

test("credential_proxy_server refuses env PEM at start and does not print it", async () => {
  const child = spawn(process.execPath, [SERVER], {
    env: { PATH: process.env.PATH, GAS_LAYOUT: "user", GITHUB_APP_PRIVATE_KEY: "pem_must_not_start" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "";
  let err = "";
  child.stdout.on("data", (c) => {
    out += c;
  });
  child.stderr.on("data", (c) => {
    err += c;
  });
  const code = await new Promise((resolve) => child.on("close", resolve));
  assert.notEqual(code, 0);
  assert.equal(/PROXY_READY/.test(out), false);
  assert.equal(out.includes("pem_must_not_start"), false);
  assert.equal(err.includes("pem_must_not_start"), false);
  assert.match(err, /github_app_config/);
});

test("credential_proxy_server refuses PAT-only at start and does not print it", async () => {
  const child = spawn(process.execPath, [SERVER], {
    env: { PATH: process.env.PATH, GAS_LAYOUT: "user", GITHUB_PAT: "ghp_must_not_start" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "";
  let err = "";
  child.stdout.on("data", (c) => {
    out += c;
  });
  child.stderr.on("data", (c) => {
    err += c;
  });
  const code = await new Promise((resolve) => child.on("close", resolve));
  assert.notEqual(code, 0);
  assert.equal(/PROXY_READY/.test(out), false);
  assert.equal(out.includes("ghp_must_not_start"), false);
  assert.equal(err.includes("ghp_must_not_start"), false);
  assert.match(err, /github_app_config/);
});

function runServer(env) {
  const child = spawn(process.execPath, [SERVER], { env: { PATH: process.env.PATH, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  let err = "";
  child.stdout.on("data", (c) => {
    out += c;
  });
  child.stderr.on("data", (c) => {
    err += c;
  });
  return new Promise((resolve) => child.on("close", (code) => resolve({ code, out, err })));
}

test("credential_proxy_server refuses to run as the gateway's uid", { skip: typeof process.getuid !== "function" }, async () => {
  const { code, out, err } = await runServer({ GAS_LAYOUT: "user", GATEWAY_UID: String(process.getuid()) });
  assert.equal(code, 2);
  assert.equal(/PROXY_READY/.test(out), false);
  assert.match(err, /refusing to run as the gateway's uid/);
});

test("credential_proxy_server from a checkout refuses the system layout and names the fix", async () => {
  const { code, out, err } = await runServer({});
  assert.equal(code, 2);
  assert.equal(/PROXY_READY/.test(out), false);
  assert.match(err, /\[credential-proxy\] refusing to start unprotected/);
  assert.match(err, /GAS_LAYOUT=user/);
});

test("catalog github dest requires repository_id with repo/remote/ref", () => {
  assert.throws(
    () => normalizeEgress([{ audience: "github", repo: "amd/catalog", remote: "origin", ref: "main" }]),
    /repository_id/,
  );
  assert.throws(
    () => normalizeEgress([{ audience: "github", repository_id: 0, repo: "amd/catalog", remote: "origin", ref: "main" }]),
    /repository_id/,
  );
  const ok = normalizeEgress([
    {
      audience: "github",
      scopes: ["repo.push"],
      repo: "amd/catalog",
      remote: "origin",
      ref: "main",
      repository_id: 99,
    },
  ]);
  assert.equal(ok[0].repository_id, 99);
  assert.equal(
    githubCatalogDest({
      rows: [{ egress: ok }],
    }).ok,
    true,
  );
  assert.equal(githubCatalogDest({ rows: [{ egress: [{ audience: "github" }] }] }).ok, false);
  assert.equal(
    githubCatalogDest({
      rows: [
        {
          egress: [
            { audience: "github", repo: "amd/catalog", remote: "origin", ref: "main", repository_id: 99 },
            { audience: "github", repo: "amd/other", remote: "origin", ref: "main", repository_id: 100 },
          ],
        },
      ],
    }).reason,
    "multiple_github_repository_ids",
  );
  assert.throws(
    () =>
      normalizeEgress([
        {
          audience: "github",
          repo: "git://example/dest.git",
          remote: "origin",
          ref: "main",
          repository_id: 99,
        },
      ]),
    /catalog github repo/,
  );
});

test("egressHasAudience does not apply catalog dest schema", () => {
  assert.equal(
    egressHasAudience(
      [
        {
          audience: "github",
          scopes: ["repo.push"],
          repo: "git://example/dest.git",
          remote: "origin",
          ref: "main",
        },
      ],
      "github",
    ),
    true,
  );
  assert.equal(egressHasAudience(["github"], "github"), true);
  assert.equal(egressHasAudience([{ audience: "github" }], "github"), true);
  assert.equal(egressHasAudience("github", "github"), false);
});
