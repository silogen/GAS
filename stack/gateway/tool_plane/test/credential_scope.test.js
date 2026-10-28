// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Purpose-bound tickets: with a broker the proxy issues a ticket only for a
// purpose the broker backs, and the hop holds the ticket to that purpose.

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { GITHUB_CREDENTIAL_HANDLE } from "../../../shared/effect_grant.js";
import {
  gitEndpoint,
  issueTicketHttp,
  pushMatchesScope,
  receivePackCommands,
  scopeAllowsRequest,
  startCredentialProxy,
} from "../../../shared/credential_proxy.js";

const ZERO = "0".repeat(40);
const OLD = "a".repeat(40);
const NEW = "b".repeat(40);
const PUSH = { purpose: "push", command_id: "run:s:n:1", repo: "amd/foo", ref: "main", precondition: ZERO, commit_sha: NEW };
const FETCH = { purpose: "fetch", command_id: "run:s:n:1", campaign_id: "C1" };

function pkt(text) {
  return `${(Buffer.byteLength(text) + 4).toString(16).padStart(4, "0")}${text}`;
}

/** A receive-pack request body as git sends it: ref updates, flush, pack. */
function pushBody(updates) {
  const lines = updates.map(([old, next, ref], i) =>
    pkt(`${old} ${next} ${ref}${i === 0 ? "\0report-status side-band-64k" : ""}\n`),
  );
  return Buffer.concat([Buffer.from(`${lines.join("")}0000`), Buffer.from("PACK\0\0\0\x02")]);
}

function hop(proxy, ticket, { method = "GET", path, body = null }) {
  const authorization = `Basic ${Buffer.from(`${ticket}:${ticket}`).toString("base64")}`;
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: new URL(proxy.url).port,
        path: `/tls/github.com${path}`,
        method,
        headers: { authorization, ...(body ? { "content-length": body.length } : {}) },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString() }));
      },
    );
    req.on("error", reject);
    if (body) req.end(body);
    else req.end();
  });
}

test("receive-pack ref updates are read from the pkt-lines before the pack", () => {
  assert.deepEqual(receivePackCommands(pushBody([[ZERO, NEW, "refs/heads/main"]])), [
    { old: ZERO, new: NEW, ref: "refs/heads/main" },
  ]);
  assert.equal(receivePackCommands(pushBody([[ZERO, NEW, "refs/heads/main"], [OLD, NEW, "refs/heads/x"]])).length, 2);
  assert.equal(receivePackCommands(Buffer.from("0000")), null);
  assert.equal(receivePackCommands(Buffer.from(`${pkt("push-cert\0report-status\n")}0000`)), null);
  assert.equal(receivePackCommands(Buffer.from("zzzz")), null);
  assert.equal(receivePackCommands(Buffer.from(pkt(`${ZERO} ${NEW} refs/heads/main`))), null);
});

test("a push body must be the grant's one ref update", () => {
  assert.equal(pushMatchesScope(pushBody([[ZERO, NEW, "refs/heads/main"]]), PUSH), true);
  assert.equal(pushMatchesScope(pushBody([[ZERO, NEW, "refs/heads/other"]]), PUSH), false);
  assert.equal(pushMatchesScope(pushBody([[ZERO, OLD, "refs/heads/main"]]), PUSH), false);
  assert.equal(pushMatchesScope(pushBody([[OLD, NEW, "refs/heads/main"]]), PUSH), false);
  assert.equal(
    pushMatchesScope(pushBody([[ZERO, NEW, "refs/heads/main"], [ZERO, NEW, "refs/heads/x"]]), PUSH),
    false,
  );
  assert.equal(pushMatchesScope(pushBody([[OLD, NEW, "refs/heads/main"]]), { ...PUSH, precondition: OLD }), true);
});

test("a fetch ticket reaches only upload-pack; a push ticket only its repo's receive-pack", () => {
  const ask = (scope, method, path) => scopeAllowsRequest(scope, { method, path });
  assert.equal(ask(FETCH, "GET", "/amd/foo.git/info/refs?service=git-upload-pack"), true);
  assert.equal(ask(FETCH, "POST", "/amd/foo.git/git-upload-pack"), true);
  assert.equal(ask(FETCH, "GET", "/amd/foo.git/info/refs?service=git-receive-pack"), false);
  assert.equal(ask(FETCH, "POST", "/amd/foo.git/git-receive-pack"), false);
  assert.equal(ask(PUSH, "GET", "/amd/foo.git/info/refs?service=git-receive-pack"), true);
  assert.equal(ask(PUSH, "POST", "/AMD/foo/git-receive-pack"), true);
  assert.equal(ask(PUSH, "POST", "/amd/other.git/git-receive-pack"), false);
  assert.equal(ask(PUSH, "POST", "/amd/foo.git/git-upload-pack"), false);
  assert.equal(ask(PUSH, "GET", "/amd/foo.git/HEAD"), false);
  assert.equal(ask(null, "GET", "/amd/foo.git/info/refs?service=git-upload-pack"), false);
  assert.equal(gitEndpoint("DELETE", "/amd/foo.git/git-receive-pack"), null);
});

test("with a broker, tickets are issued per purpose and the hop holds each to it", async () => {
  const asked = [];
  const broker = async (msg) => {
    asked.push(msg);
    if (msg.command_id === "run:s:n:refused") return { ok: false, error: "writer_lease_not_active" };
    return { ok: true, scope: msg.purpose === "push" ? PUSH : FETCH };
  };
  const upstream = [];
  const proxy = await startCredentialProxy({
    secret: "ghs_installation",
    broker,
    requestUpstream: async (spec) => {
      upstream.push(spec);
      return { status: 200, headers: {}, body: Buffer.from("ok") };
    },
  });
  try {
    const unscoped = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE);
    assert.equal(unscoped.ok, false);
    assert.equal(unscoped.reason, "ticket_scope");
    const refused = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE, {
      purpose: "fetch",
      command_id: "run:s:n:refused",
    });
    assert.equal(refused.ok, false);
    assert.equal(refused.reason, "writer_lease_not_active");

    const fetch = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE, FETCH);
    assert.equal(fetch.ok, true);
    assert.deepEqual(asked.at(-1), { op: "ticket.check", purpose: "fetch", command_id: FETCH.command_id, campaign_id: "C1" });
    assert.equal((await hop(proxy, fetch.ticket, { path: "/amd/foo.git/info/refs?service=git-upload-pack" })).status, 200);
    assert.equal((await hop(proxy, fetch.ticket, { path: "/amd/foo.git/info/refs?service=git-receive-pack" })).status, 403);
    const pushWithFetch = await hop(proxy, fetch.ticket, {
      method: "POST",
      path: "/amd/foo.git/git-receive-pack",
      body: pushBody([[ZERO, NEW, "refs/heads/main"]]),
    });
    assert.equal(pushWithFetch.status, 403);
    assert.equal(upstream.length, 1);
    assert.equal(upstream[0].headers.authorization, `Basic ${Buffer.from("x-access-token:ghs_installation").toString("base64")}`);

    const push = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE, {
      purpose: "push",
      command_id: PUSH.command_id,
    });
    assert.equal(push.ok, true);
    const other = await hop(proxy, push.ticket, {
      method: "POST",
      path: "/amd/foo.git/git-receive-pack",
      body: pushBody([[ZERO, OLD, "refs/heads/main"]]),
    });
    assert.equal(other.status, 403);
    assert.match(other.body, /ref_update_not_granted/);
    const fetchWithPush = await hop(proxy, push.ticket, {
      method: "POST",
      path: "/amd/foo.git/git-upload-pack",
      body: Buffer.from("0000"),
    });
    assert.equal(fetchWithPush.status, 403);
    assert.equal(upstream.length, 1);
    const granted = await hop(proxy, push.ticket, {
      method: "POST",
      path: "/amd/foo.git/git-receive-pack",
      body: pushBody([[ZERO, NEW, "refs/heads/main"]]),
    });
    assert.equal(granted.status, 200);
    assert.equal(upstream.length, 2);
    assert.equal(upstream[1].path, "/amd/foo.git/git-receive-pack");
  } finally {
    await proxy.close();
  }
});

test("without a broker, tickets stay unscoped as before", async () => {
  const upstream = [];
  const proxy = await startCredentialProxy({
    secret: "ghs_installation",
    requestUpstream: async (spec) => {
      upstream.push(spec);
      return { status: 200, headers: {}, body: Buffer.alloc(0) };
    },
  });
  try {
    const issued = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE);
    assert.equal(issued.ok, true);
    assert.equal((await hop(proxy, issued.ticket, { path: "/amd/foo.git/info/refs?service=git-receive-pack" })).status, 200);
    assert.equal(upstream.length, 1);
  } finally {
    await proxy.close();
  }
});
