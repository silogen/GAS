// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Opening a pull request (shared/pull_request.js): where one may go, the
// digest that binds what it says, the token minted for it alone, and the
// credential proxy's /pull-request, which opens one only on the broker's yes.

import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";

import { assertCatalog } from "./catalog.js";
import { openPullRequestHttp, startCredentialProxy } from "./credential_proxy.js";
import { GithubAppMinter, PULL_REQUESTS_WRITE } from "./github_app_token.js";
import {
  PULL_REQUEST_LIMITS,
  catalogGrantsPullRequests,
  pullRequestDest,
  pullRequestDigest,
  pullRequestRefusal,
} from "./pull_request.js";

const ITEM = {
  audience: "github",
  scopes: ["repo.push", "repo.pull_request"],
  repo: "octocat/hello",
  remote: "origin",
  ref: "main",
  refs: "agent/*",
  repository_id: 1,
};
const SHA = "0123456789abcdef0123456789abcdef01234567";
const MOVED = "fedcba9876543210fedcba9876543210fedcba98";
const PR = { repo: "octocat/hello", base: "main", head: "agent/fix-42", head_sha: SHA, title: "fix(x): one thing", body: "Fixes it.\r\n\nTested: yes" };

const publish = (egress) => ({
  role_id: 0,
  label: "Publish",
  description: "Push",
  envelope: "WriteCapable",
  project: "local",
  approval: "require_approval",
  egress,
});

test("a pull request goes from a branch under the row's refs into its ref, on the repository it names", () => {
  const dest = pullRequestDest(ITEM);
  assert.deepEqual(dest, { ok: true, reason: null, repo: "octocat/hello", base: "main", refs: "agent/*", repository_id: 1 });
  assert.equal(pullRequestRefusal(dest, PR), null);
  assert.equal(pullRequestRefusal(dest, { ...PR, body: "" }), null, "no body");
  for (const [ask, why] of [
    [{ ...PR, base: "release" }, "base_not_allowed"],
    [{ ...PR, head: "main" }, "head_not_allowed"],
    [{ ...PR, head: "feature/x" }, "head_not_allowed"],
    [{ ...PR, head: "agent/" }, "head_not_allowed"],
    [{ ...PR, head: "agent/../main" }, "head_not_allowed"],
    [{ ...PR, head_sha: undefined }, "bad_head_sha"],
    [{ ...PR, head_sha: SHA.slice(0, 12) }, "bad_head_sha"],
    [{ ...PR, head_sha: SHA.toUpperCase() }, "bad_head_sha"],
    [{ ...PR, head_sha: "HEAD" }, "bad_head_sha"],
    [{ ...PR, title: "" }, "bad_title"],
    [{ ...PR, title: "two\nlines" }, "bad_title"],
    [{ ...PR, title: "x".repeat(PULL_REQUEST_LIMITS.title_chars + 1) }, "bad_title"],
    [{ ...PR, body: "x".repeat(PULL_REQUEST_LIMITS.body_chars + 1) }, "bad_body"],
    [{ ...PR, body: "bell\u0007" }, "bad_body"],
  ]) {
    assert.equal(pullRequestRefusal(dest, ask), why, JSON.stringify(ask));
  }
  for (const [item, why] of [
    [{ ...ITEM, scopes: ["repo.push"] }, "no_pull_request_scope"],
    [{ ...ITEM, audience: "web" }, "no_pull_request_scope"],
    [{ audience: "github", scopes: ["repo.pull_request"], refs: "agent/*" }, "dest_not_named"],
    [{ ...ITEM, repository_id: null }, "dest_not_named"],
    [{ ...ITEM, refs: undefined }, "no_head_pattern"],
    [null, "no_pull_request_scope"],
  ]) {
    assert.equal(pullRequestDest(item).reason, why, JSON.stringify(item));
    assert.equal(pullRequestRefusal(pullRequestDest(item), PR), why);
  }
});

test("the digest binds repo, base, head, head commit, title and body", () => {
  const d = pullRequestDigest(PR);
  assert.match(d, /^sha256:[0-9a-f]{64}$/);
  assert.equal(pullRequestDigest({ ...PR }), d);
  for (const key of ["repo", "base", "head", "head_sha", "title", "body"]) assert.notEqual(pullRequestDigest({ ...PR, [key]: `${PR[key]}x` }), d, key);
  assert.notEqual(pullRequestDigest({ ...PR, head_sha: MOVED }), d);
  assert.notEqual(pullRequestDigest({ ...PR, title: "a", body: "b" }), pullRequestDigest({ ...PR, title: "a\",\"b", body: "" }));
});

test("the catalog: repo.pull_request is a github scope, and refs may stand before the repo is pinned", () => {
  const unpinned = assertCatalog({ schema_version: 2, rows: [publish([{ audience: "github", scopes: ["repo.push", "repo.pull_request"], refs: "agent/*" }])] });
  assert.equal(catalogGrantsPullRequests(unpinned), true);
  assert.equal(pullRequestDest(unpinned.rows[0].egress[0]).reason, "dest_not_named");
  assert.equal(catalogGrantsPullRequests(assertCatalog({ schema_version: 2, rows: [publish([{ audience: "github", scopes: ["repo.push"] }])] })), false);
  assert.throws(
    () => assertCatalog({ schema_version: 2, rows: [publish([{ audience: "mail", scopes: ["repo.pull_request"], slot: "m", from: "A <a@x.com>", to: "B <b@x.com>" }])] }),
    /repo.pull_request is a github scope/,
  );
  assert.throws(() => assertCatalog({ schema_version: 2, rows: [publish([{ audience: "github", refs: "main/*" }])] }), /refs must be agent/);
  assert.throws(() => assertCatalog({ schema_version: 2, rows: [publish([{ audience: "github", ref: "main", refs: "agent/*" }])] }), /needs repo, remote, ref/);
});

const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const PEM = privateKey.export({ type: "pkcs1", format: "pem" });

/** api.github.com as the minter calls it: the mint answer is `granted`, or
 *  `mintStatus`; the installation was granted `installed`. */
function fakeGithub({
  granted = { pull_requests: "write", contents: "read" },
  installed = { pull_requests: "write", contents: "write", metadata: "read" },
  mintStatus = 201,
  repoName = "octocat/hello",
  pulls = { status: 201, json: { number: 7, html_url: "https://github.com/octocat/hello/pull/7" } },
} = {}) {
  const calls = [];
  const fetchImpl = async (req) => {
    calls.push(req);
    if (req.path.endsWith("/access_tokens")) {
      if (mintStatus !== 201) return { status: mintStatus, json: { message: "The permissions requested are not granted to this installation." } };
      return {
        status: 201,
        json: { token: "ghs_pr", expires_at: new Date(Date.now() + 3600_000).toISOString(), repositories: [{ id: 1, full_name: repoName }], permissions: granted },
      };
    }
    if (req.method === "GET" && req.path === "/app/installations/2") return { status: 200, json: { id: 2, permissions: installed } };
    if (req.method === "DELETE") return { status: 204, json: null };
    return pulls;
  };
  return { calls, fetchImpl };
}

const minterWith = (gh) => new GithubAppMinter({ appId: "1", installationId: "2", privateKey: PEM, repositoryId: 1, catalogRepo: "octocat/hello", fetchImpl: gh.fetchImpl });

test("the pull request token: pull_requests:write and contents:read only, on the catalog repo, used once and invalidated; the push token is not touched", async () => {
  const gh = fakeGithub();
  const minter = minterWith(gh);
  const out = await minter.callOnce(PULL_REQUESTS_WRITE, { method: "POST", path: "/repos/octocat/hello/pulls", body: { title: "t" }, repo: "octocat/hello" });
  assert.equal(out.ok, true);
  assert.equal(out.answer.json.number, 7);
  assert.deepEqual(gh.calls[0].body, { repository_ids: [1], permissions: { pull_requests: "write", contents: "read" } });

  const contentsWrite = fakeGithub({ granted: { pull_requests: "write", contents: "write" } });
  const tooMuch = await minterWith(contentsWrite).callOnce(PULL_REQUESTS_WRITE, { method: "POST", path: "/repos/octocat/hello/pulls", repo: "octocat/hello" });
  assert.deepEqual([tooMuch.ok, tooMuch.reason], [false, "contents_read_required"], "a token that could push is not used to open a pull request");
  assert.deepEqual([gh.calls[1].method, gh.calls[1].path, gh.calls[1].auth], ["POST", "/repos/octocat/hello/pulls", "Bearer ghs_pr"]);
  assert.deepEqual([gh.calls[2].method, gh.calls[2].path, gh.calls[2].auth], ["DELETE", "/installation/token", "Bearer ghs_pr"]);
  assert.equal(minter.currentToken(), "", "the push token is minted separately, and was not");

  const contentsOnly = fakeGithub({ granted: { contents: "write" } });
  const refused = await minterWith(contentsOnly).callOnce(PULL_REQUESTS_WRITE, { method: "POST", path: "/repos/octocat/hello/pulls", repo: "octocat/hello" });
  assert.deepEqual([refused.ok, refused.reason], [false, "pull_requests_write_required"]);
  assert.deepEqual(contentsOnly.calls.map((c) => c.method), ["POST", "DELETE"], "nothing called with it, and it is invalidated");

  const other = fakeGithub();
  const elsewhere = await minterWith(other).callOnce(PULL_REQUESTS_WRITE, { method: "POST", path: "/repos/octocat/other/pulls", repo: "octocat/other" });
  assert.deepEqual([elsewhere.ok, elsewhere.reason], [false, "repository_id_name_mismatch"]);
  assert.deepEqual(other.calls.map((c) => c.method), ["POST", "DELETE"]);
});

test("withToken: a few calls on one pull request token, invalidated once after them", async () => {
  const gh = fakeGithub();
  const out = await minterWith(gh).withToken(PULL_REQUESTS_WRITE, "octocat/hello", async (call) => {
    const a = await call({ method: "GET", path: "/repos/octocat/hello/git/ref/heads/agent/fix-42" });
    const b = await call({ method: "POST", path: "/repos/octocat/hello/pulls", body: { title: "t" } });
    return [a.status, b.status];
  });
  assert.equal(out.ok, true);
  assert.deepEqual(out.value, [201, 201]);
  assert.deepEqual(
    gh.calls.map((c) => [c.method, c.auth ?? null]).slice(1),
    [
      ["GET", "Bearer ghs_pr"],
      ["POST", "Bearer ghs_pr"],
      ["DELETE", "Bearer ghs_pr"],
    ],
  );
});

test("an installation without pull_requests: write is named as such, at mint and at the proxy's start", async () => {
  const refused = await minterWith(fakeGithub({ mintStatus: 422 })).callOnce(PULL_REQUESTS_WRITE, { method: "POST", path: "/repos/octocat/hello/pulls", repo: "octocat/hello" });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, "github_app_permission");
  assert.match(refused.detail, /must grant pull_requests: write, contents: read/);
  const other = await minterWith(fakeGithub({ mintStatus: 403 })).callOnce(PULL_REQUESTS_WRITE, { method: "POST", path: "/x", repo: "octocat/hello" });
  assert.equal(other.reason, "github_app_mint", "only GitHub's 422 is read as a missing permission");

  assert.deepEqual(await minterWith(fakeGithub()).missingPermissions(PULL_REQUESTS_WRITE), { ok: true, reason: null, missing: [] });
  const pushOnly = await minterWith(fakeGithub({ installed: { contents: "write", metadata: "read" } })).missingPermissions(PULL_REQUESTS_WRITE);
  assert.deepEqual(pushOnly.missing, ["pull_requests: write"], "contents: write covers contents: read");
  const readOnly = await minterWith(fakeGithub({ installed: { pull_requests: "read" } })).missingPermissions(PULL_REQUESTS_WRITE);
  assert.deepEqual(readOnly.missing, ["pull_requests: write", "contents: read"]);
});

/** The proxy's minter: `branchAt` is where GitHub says the branch is, `pulls` what opening one answers. */
async function withProxy({ broker = undefined, minterAnswer = null, branchAt = SHA, pulls = null } = {}, fn) {
  const asked = [];
  const called = [];
  const brokerFn =
    broker === null
      ? null
      : broker ??
        (async (msg) => {
          asked.push(msg);
          const ok = msg.approval_id === "a1" && msg.head_sha === PR.head_sha && msg.digest === pullRequestDigest(PR);
          return ok
            ? {
                ok: true,
                check_id: "chk_pr",
                scope: { purpose: "pull_request", approval_id: "a1", repo: PR.repo, repository_id: 1, base: PR.base, head: PR.head, head_sha: msg.head_sha, digest: msg.digest },
              }
            : { ok: false, error: "not_what_was_approved" };
        });
  const answer = (req) => {
    if (req.method === "GET") return branchAt ? { status: 200, json: { ref: `refs/heads/${PR.head}`, object: { sha: branchAt } } } : { status: 404, json: { message: "Not Found" } };
    if (req.method === "PATCH") return { status: 200, json: { state: "closed" } };
    return pulls ?? { status: 201, json: { number: 7, html_url: "https://github.com/octocat/hello/pull/7", head: { sha: SHA } } };
  };
  const minter = {
    currentToken: () => "",
    mint: async () => ({ ok: false, reason: "unused" }),
    invalidate: async () => ({ ok: true }),
    withToken: async (permissions, repo, fn) => {
      if (minterAnswer) return minterAnswer;
      const value = await fn(async (req) => {
        called.push({ permissions, repo, req });
        return answer(req);
      });
      return { ok: true, reason: null, value, repo };
    },
  };
  const logged = [];
  const proxy = await startCredentialProxy({ secret: "unused", minter, broker: brokerFn, log: (line) => logged.push(line) });
  try {
    await fn({ open: (ask) => openPullRequestHttp(proxy.ticketSock, ask), asked, called, logged });
  } finally {
    await proxy.close();
  }
}

test("/pull-request opens exactly the approved pull request, once the broker says so", { skip: process.platform === "win32" }, async () => {
  await withProxy({}, async ({ open, asked, called, logged }) => {
    assert.deepEqual(await open({ approval_id: "a1", ...PR }), { ok: true, number: 7, html_url: "https://github.com/octocat/hello/pull/7" });
    const line = "credential proxy: check_id=chk_pr pull_request a1 POST octocat/hello";
    assert.deepEqual(logged, [`${line} sending`, `${line} -> 201`]);
    assert.deepEqual(asked, [
      { op: "ticket.check", purpose: "pull_request", approval_id: "a1", repo: PR.repo, base: PR.base, head: PR.head, head_sha: SHA, digest: pullRequestDigest(PR) },
    ]);
    assert.deepEqual(called, [
      { permissions: PULL_REQUESTS_WRITE, repo: "octocat/hello", req: { method: "GET", path: "/repos/octocat/hello/git/ref/heads/agent/fix-42" } },
      {
        permissions: PULL_REQUESTS_WRITE,
        repo: "octocat/hello",
        req: { method: "POST", path: "/repos/octocat/hello/pulls", body: { title: PR.title, body: PR.body, head: PR.head, base: PR.base } },
      },
    ]);
    assert.deepEqual(await open({ approval_id: "a1", ...PR, body: "something else" }), { ok: false, reason: "not_what_was_approved" });
    assert.deepEqual(await open({ approval_id: "a1", ...PR, head_sha: MOVED }), { ok: false, reason: "not_what_was_approved" });
    assert.deepEqual(await open({ approval_id: "a1", ...PR, title: "two\nlines" }), { ok: false, reason: "bad_title" });
    assert.deepEqual(await open({ approval_id: "a1", ...PR, head: undefined }), { ok: false, reason: "invalid_request" });
    assert.deepEqual(await open({ approval_id: "a1", ...PR, head_sha: undefined }), { ok: false, reason: "invalid_request" });
    assert.deepEqual(await open({ approval_id: "a1", ...PR, head_sha: "HEAD" }), { ok: false, reason: "bad_head_sha" });
    assert.equal(asked.length, 3, "a malformed request never reaches the broker");
    assert.equal(called.length, 2, "nor GitHub, nor does one the broker refused");
  });
});

test("/pull-request: a branch that is not at the approved commit is not opened; one that moves while it opens is closed again", { skip: process.platform === "win32" }, async () => {
  await withProxy({ branchAt: MOVED }, async ({ open, called }) => {
    const out = await open({ approval_id: "a1", ...PR });
    assert.deepEqual([out.ok, out.reason], [false, "head_moved"]);
    assert.match(out.detail, /agent\/fix-42 is at fedcba987654/);
    assert.deepEqual(called.map((c) => c.req.method), ["GET"], "nothing is opened");
  });
  await withProxy({ branchAt: null }, async ({ open, called }) => {
    const out = await open({ approval_id: "a1", ...PR });
    assert.deepEqual([out.ok, out.reason], [false, "head_moved"]);
    assert.match(out.detail, /no branch agent\/fix-42/);
    assert.equal(called.length, 1);
  });
  const raced = { status: 201, json: { number: 8, html_url: "https://github.com/octocat/hello/pull/8", head: { sha: MOVED } } };
  await withProxy({ pulls: raced }, async ({ open, called }) => {
    const out = await open({ approval_id: "a1", ...PR });
    assert.deepEqual([out.ok, out.reason, out.detail], [false, "head_moved_after_open", "#8 closed"]);
    assert.deepEqual(called.at(-1).req, { method: "PATCH", path: "/repos/octocat/hello/pulls/8", body: { state: "closed" } });
  });
});

test("/pull-request: no broker, nothing opened; GitHub's refusal comes back as such", { skip: process.platform === "win32" }, async () => {
  await withProxy({ broker: null }, async ({ open, called }) => {
    assert.deepEqual(await open({ approval_id: "a1", ...PR }), { ok: false, reason: "pull_request_needs_broker" });
    assert.equal(called.length, 0);
  });
  const exists = { status: 422, json: { message: "A pull request already exists for octocat:agent/fix-42." } };
  await withProxy({ pulls: exists }, async ({ open }) => {
    const out = await open({ approval_id: "a1", ...PR });
    assert.deepEqual([out.ok, out.reason, out.status], [false, "github_refused", 422]);
    assert.match(out.detail, /already exists/);
  });
  await withProxy({ minterAnswer: { ok: false, reason: "pull_requests_write_required" } }, async ({ open }) => {
    assert.deepEqual(await open({ approval_id: "a1", ...PR }), { ok: false, reason: "pull_requests_write_required" });
  });
  const missing = { ok: false, reason: "github_app_permission", detail: "the GitHub App installation must grant pull_requests: write, contents: read: 422" };
  await withProxy({ minterAnswer: missing }, async ({ open }) => {
    const out = await open({ approval_id: "a1", ...PR });
    assert.deepEqual([out.ok, out.reason], [false, "github_app_permission"]);
    assert.match(out.detail, /must grant pull_requests: write/, "the gateway can tell the agent which permission");
  });
});
