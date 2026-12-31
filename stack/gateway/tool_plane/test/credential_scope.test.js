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

test("with a broker, every send upstream is asked again; a revoke after the ticket stops it", async () => {
  const asked = [];
  let live = true;
  const broker = async (msg) => {
    asked.push(msg);
    if (!live) return { ok: false, error: "lease_not_active", check_id: "chk_no" };
    return { ok: true, check_id: `chk_${asked.length}`, scope: msg.purpose === "push" ? PUSH : FETCH };
  };
  const upstream = [];
  let firstAnswer = 200;
  const logged = [];
  const proxy = await startCredentialProxy({
    secret: "ghs_installation",
    log: (line) => logged.push(line),
    broker,
    minter: { mint: async () => ({ ok: true, token: "ghs_reminted" }) },
    requestUpstream: async (spec) => {
      upstream.push(spec);
      assert.match(logged.at(-1), / sending$/, "recorded before it is sent");
      const status = upstream.length === 1 ? firstAnswer : 200;
      return { status, headers: {}, body: Buffer.from("ok") };
    },
  });
  const push = (ticket) =>
    hop(proxy, ticket, { method: "POST", path: "/amd/foo.git/git-receive-pack", body: pushBody([[ZERO, NEW, "refs/heads/main"]]) });
  try {
    const fetch = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE, FETCH);
    const pushTicket = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE, { purpose: "push", command_id: PUSH.command_id });
    assert.equal(fetch.ok && pushTicket.ok, true);
    assert.deepEqual(
      asked.map((m) => m.stage),
      [undefined, undefined],
      "issuing asks at the issue stage",
    );

    // Revoked between issue and send: neither ticket reaches upstream.
    live = false;
    const refusedPush = await push(pushTicket.ticket);
    assert.equal(refusedPush.status, 403);
    assert.match(refusedPush.body, /lease_not_active/);
    const refusedFetch = await hop(proxy, fetch.ticket, { path: "/amd/foo.git/info/refs?service=git-upload-pack" });
    assert.equal(refusedFetch.status, 403);
    assert.equal(upstream.length, 0);
    assert.deepEqual(logged, [], "nothing was sent, so no send is recorded");
    assert.deepEqual(asked.at(-2), { op: "ticket.check", stage: "effect", purpose: "push", command_id: PUSH.command_id, campaign_id: null });
    assert.deepEqual(asked.at(-1), { op: "ticket.check", stage: "effect", purpose: "fetch", command_id: FETCH.command_id, campaign_id: "C1" });

    // Live again; the remint retry is asked again before it goes out.
    live = true;
    firstAnswer = 401;
    const before = asked.length;
    const sent = await push(pushTicket.ticket);
    assert.equal(sent.status, 200);
    assert.equal(upstream.length, 2);
    assert.equal(asked.length - before, 2, "one check per send, the retry included");
    const line = (n) => `credential proxy: check_id=chk_${n} push ${PUSH.command_id} POST git-receive-pack amd/foo`;
    assert.deepEqual(
      logged,
      [`${line(before + 1)} sending`, `${line(before + 1)} -> 401`, `${line(before + 2)} sending`, `${line(before + 2)} -> 200`],
      "each send names the broker's own decision, and no token",
    );
  } finally {
    await proxy.close();
  }
});

test("with a broker that does not answer, or answers another scope, the hop sends nothing", async () => {
  let answer;
  const upstream = [];
  let issuing = true;
  const proxy = await startCredentialProxy({
    secret: "ghs_installation",
    broker: async (msg) => (issuing ? { ok: true, scope: FETCH } : answer(msg)),
    requestUpstream: async (spec) => {
      upstream.push(spec);
      return { status: 200, headers: {}, body: Buffer.alloc(0) };
    },
  });
  try {
    const fetch = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE, FETCH);
    assert.equal(fetch.ok, true);
    issuing = false;
    const cases = [
      [
        "broker_unavailable",
        async () => {
          throw new Error("socket gone");
        },
      ],
      ["broker_timeout", async () => ({ ok: false, error: "broker_timeout" })],
      ["broker_refused", async () => null],
      ["decision_not_recorded", async () => ({ ok: false, error: "decision_not_recorded" })],
      ["ticket_scope", async () => ({ ok: true, check_id: "chk_1", scope: { ...FETCH, command_id: "run:s:n:2" } })],
    ];
    for (const [reason, fn] of cases) {
      answer = fn;
      const out = await hop(proxy, fetch.ticket, { path: "/amd/foo.git/info/refs?service=git-upload-pack" });
      assert.equal(out.status, 403, reason);
      assert.match(out.body, new RegExp(reason), reason);
    }
    assert.equal(upstream.length, 0);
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
