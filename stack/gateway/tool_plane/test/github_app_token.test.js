// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  GithubAppMinter,
  catalogFullName,
  mintInstallationToken,
  namesMatch,
  parseRepositoryId,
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

test("full_name disagreement with catalog dest refuses", async () => {
  const fetch = scriptedFetch([{ status: 200, json: { full_name: "amd/other" } }]);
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
  assert.equal(out.reason, "repository_id_name_mismatch");
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].method, "GET");
  assert.equal(fetch.calls[0].path, "/repositories/99");
});

test("POST always sends repository_ids and never omits them", async () => {
  const fetch = scriptedFetch([
    { status: 200, json: { full_name: "amd/catalog" } },
    {
      status: 201,
      json: { token: "ghs_minted", expires_at: new Date(Date.now() + 3600_000).toISOString() },
    },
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
  assert.equal(out.ok, true);
  assert.equal(out.token, "ghs_minted");
  assert.equal(fetch.calls.length, 2);
  assert.equal(fetch.calls[1].method, "POST");
  assert.equal(fetch.calls[1].path, "/app/installations/2/access_tokens");
  assert.deepEqual(fetch.calls[1].body, { repository_ids: [99] });
  assert.ok(signAppJwt("1", PEM));
  assert.equal(catalogFullName("amd/catalog"), "amd/catalog");
  assert.equal(namesMatch("AMD/Catalog", "amd/catalog"), true);
});

test("id→full_name cache skips GET while the token lifetime is live", async () => {
  const until = Date.now() + 3600_000;
  const fetch = scriptedFetch([
    {
      status: 201,
      json: { token: "ghs_cached", expires_at: new Date(until).toISOString() },
    },
  ]);
  const out = await mintInstallationToken({
    appId: "1",
    installationId: "2",
    privateKey: PEM,
    repositoryIds: [99],
    catalogRepositoryId: 99,
    catalogRepo: "amd/catalog",
    fetchImpl: fetch.impl,
    nameCache: { id: 99, full_name: "amd/catalog", until },
  });
  assert.equal(out.ok, true);
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].method, "POST");
});

test("GithubAppMinter remint is one force mint, not a loop", async () => {
  const fetch = scriptedFetch([
    { status: 200, json: { full_name: "amd/catalog" } },
    {
      status: 201,
      json: { token: "ghs_a", expires_at: new Date(Date.now() + 3600_000).toISOString() },
    },
    { status: 200, json: { full_name: "amd/catalog" } },
    {
      status: 201,
      json: { token: "ghs_b", expires_at: new Date(Date.now() + 3600_000).toISOString() },
    },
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

test("scrubStandingGithubEnv drops PAT before App config is read", () => {
  const env = { GITHUB_PAT: "ghp_x", GITHUB_APP_ID: "", GITHUB_APP_INSTALLATION_ID: "" };
  const cfg = readGithubAppConfig(env);
  assert.equal(cfg.ok, false);
  assert.equal(cfg.reason, "github_app_config");
  assert.equal(env.GITHUB_PAT, undefined);
  const leftover = { GITHUB_PAT: "ghp_x", EGRESS_GITHUB_TOKEN: "y", GITHUB_TOKEN: "z", GH_TOKEN: "t" };
  scrubStandingGithubEnv(leftover);
  assert.equal(leftover.GITHUB_PAT, undefined);
  assert.equal(leftover.GH_TOKEN, undefined);
});

test("credential_proxy_server refuses PAT-only at start and does not print it", async () => {
  const child = spawn(process.execPath, [SERVER], {
    env: { PATH: process.env.PATH, GITHUB_PAT: "ghp_must_not_start" },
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
