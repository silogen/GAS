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
const PR = { repo: "octocat/hello", base: "main", head: "agent/fix-42", title: "fix(x): one thing", body: "Fixes it.\r\n\nTested: yes" };

const publish = (egress) => ({
  role_id: 0,
  label: "Publish",
  description: "Push",
  envelope: "WriteCapable",
  authority_boundary: true,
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

test("the digest binds repo, base, head, title and body", () => {
  const d = pullRequestDigest(PR);
  assert.match(d, /^sha256:[0-9a-f]{64}$/);
  assert.equal(pullRequestDigest({ ...PR }), d);
  for (const key of ["repo", "base", "head", "title", "body"]) assert.notEqual(pullRequestDigest({ ...PR, [key]: `${PR[key]}x` }), d, key);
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

/** api.github.com as the minter calls it: the mint answer is `granted`. */
function fakeGithub({ granted = { pull_requests: "write", contents: "read" }, repoName = "octocat/hello", pulls = { status: 201, json: { number: 7, html_url: "https://github.com/octocat/hello/pull/7" } } } = {}) {
  const calls = [];
  const fetchImpl = async (req) => {
    calls.push(req);
    if (req.path.endsWith("/access_tokens")) {
      return {
        status: 201,
        json: { token: "ghs_pr", expires_at: new Date(Date.now() + 3600_000).toISOString(), repositories: [{ id: 1, full_name: repoName }], permissions: granted },
      };
    }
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

async function withProxy({ broker = undefined, minterAnswer = null } = {}, fn) {
  const asked = [];
  const called = [];
  const brokerFn =
    broker === null
      ? null
      : broker ??
        (async (msg) => {
          asked.push(msg);
          const ok = msg.approval_id === "a1" && msg.digest === pullRequestDigest(PR);
          return ok
            ? { ok: true, scope: { purpose: "pull_request", approval_id: "a1", repo: PR.repo, repository_id: 1, base: PR.base, head: PR.head, digest: msg.digest } }
            : { ok: false, error: "not_what_was_approved" };
        });
  const minter = {
    currentToken: () => "",
    mint: async () => ({ ok: false, reason: "unused" }),
    invalidate: async () => ({ ok: true }),
    callOnce: async (permissions, req) => {
      called.push({ permissions, req });
      return minterAnswer ?? { ok: true, answer: { status: 201, json: { number: 7, html_url: "https://github.com/octocat/hello/pull/7" } } };
    },
  };
  const proxy = await startCredentialProxy({ secret: "unused", minter, broker: brokerFn });
  try {
    await fn({ open: (ask) => openPullRequestHttp(proxy.ticketSock, ask), asked, called });
  } finally {
    await proxy.close();
  }
}

test("/pull-request opens exactly the approved pull request, once the broker says so", { skip: process.platform === "win32" }, async () => {
  await withProxy({}, async ({ open, asked, called }) => {
    assert.deepEqual(await open({ approval_id: "a1", ...PR }), { ok: true, number: 7, html_url: "https://github.com/octocat/hello/pull/7" });
    assert.deepEqual(asked, [{ op: "ticket.check", purpose: "pull_request", approval_id: "a1", repo: PR.repo, base: PR.base, head: PR.head, digest: pullRequestDigest(PR) }]);
    assert.deepEqual(called, [
      {
        permissions: PULL_REQUESTS_WRITE,
        req: { method: "POST", path: "/repos/octocat/hello/pulls", body: { title: PR.title, body: PR.body, head: PR.head, base: PR.base }, repo: "octocat/hello" },
      },
    ]);
    assert.deepEqual(await open({ approval_id: "a1", ...PR, body: "something else" }), { ok: false, reason: "not_what_was_approved" });
    assert.deepEqual(await open({ approval_id: "a1", ...PR, title: "two\nlines" }), { ok: false, reason: "bad_title" });
    assert.deepEqual(await open({ approval_id: "a1", ...PR, head: undefined }), { ok: false, reason: "invalid_request" });
    assert.equal(asked.length, 2, "a malformed request never reaches the broker");
    assert.equal(called.length, 1, "nor GitHub, nor does one the broker refused");
  });
});

test("/pull-request: no broker, nothing opened; GitHub's refusal comes back as such", { skip: process.platform === "win32" }, async () => {
  await withProxy({ broker: null }, async ({ open, called }) => {
    assert.deepEqual(await open({ approval_id: "a1", ...PR }), { ok: false, reason: "pull_request_needs_broker" });
    assert.equal(called.length, 0);
  });
  const exists = { ok: true, answer: { status: 422, json: { message: "A pull request already exists for octocat:agent/fix-42." } } };
  await withProxy({ minterAnswer: exists }, async ({ open }) => {
    const out = await open({ approval_id: "a1", ...PR });
    assert.deepEqual([out.ok, out.reason, out.status], [false, "github_refused", 422]);
    assert.match(out.detail, /already exists/);
  });
  await withProxy({ minterAnswer: { ok: false, reason: "pull_requests_write_required" } }, async ({ open }) => {
    assert.deepEqual(await open({ approval_id: "a1", ...PR }), { ok: false, reason: "pull_requests_write_required" });
  });
});
