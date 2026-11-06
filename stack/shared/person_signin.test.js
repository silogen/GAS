// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-person sign-in, the credential proxy's side (shared/person_signin.js),
// against a stand-in authorization server and a stand-in MCP server that
// takes only its tokens.

import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { personServersFromEnv } from "./person_auth.js";
import { PersonSignin, PersonTokenStore, oauthFetch } from "./person_signin.js";
import { startFakeAuthorizationServer } from "./testing/fake_authorization_server.js";
import { startFakeBearerMcpServer } from "./testing/fake_bearer_mcp_server.js";

const ROOT = "root-alice";

async function setup({ as: asOpts = {}, mcp: mcpOpts = {}, oauth = {}, broker, clock = null } = {}) {
  const as = await startFakeAuthorizationServer(asOpts);
  const mcp = await startFakeBearerMcpServer({ authorizationServer: as, ...mcpOpts });
  const dir = mkdtempSync(join(tmpdir(), "person-signin-"));
  const entry = { name: "docs", url: mcp.url, auth: "person", oauth: { authorization_server: `${as.base}/oauth`, client_id: "gas-test", scopes: ["read"], ...oauth } };
  const servers = personServersFromEnv({ GAS_MCP_SERVERS: JSON.stringify([entry]) });
  const logs = [];
  const checks = [];
  const owners = new Map([[ROOT, 1001]]);
  const ask =
    broker === undefined
      ? async (msg) => {
          checks.push(msg);
          return owners.has(msg.lease_id) ? { ok: true, uid: owners.get(msg.lease_id) } : { ok: false, error: "unknown_lease" };
        }
      : broker;
  const store = new PersonTokenStore(join(dir, "cred", "tokens.json"));
  const make = (opts = {}) =>
    new PersonSignin({ servers, store, broker: ask, log: (m) => logs.push(m), minPollMs: 5, ...(clock ? { now: () => clock.at } : {}), ...opts });
  return {
    as, mcp, dir, servers, logs, checks, owners, store, make,
    signin: make(),
    close: async () => {
      await mcp.close();
      await as.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

async function deviceSignin(t, uid, subject, signin = t.signin) {
  const s = await signin.start(uid, "docs");
  assert.equal(s.ok, true, JSON.stringify(s));
  assert.equal(s.flow, "device");
  const done = signin.finish(uid, s.signin_id);
  t.as.approve(s.user_code, subject);
  return done;
}

async function whoami(url, token) {
  const client = new Client({ name: "t", version: "0.1.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  try {
    return (await client.callTool({ name: "whoami", arguments: {} })).content[0].text;
  } finally {
    await client.close();
  }
}

test("device flow: the person enters the code on any machine; the proxy keeps the tokens and gives the live root's owner the access token, never the refresh token", async () => {
  const t = await setup();
  try {
    const s = await t.signin.start(1001, "docs");
    assert.deepEqual([s.ok, s.flow, s.server], [true, "device", "docs"]);
    assert.match(s.verification_uri, /\/oauth\/activate$/);
    assert.ok(s.user_code && s.expires_in > 0);
    const done = t.signin.finish(1001, s.signin_id);
    t.as.approve(s.user_code, "alice");
    const signed = await done;
    assert.deepEqual([signed.ok, signed.server, signed.scope, signed.refreshable], [true, "docs", "read", true]);
    assert.equal((await t.signin.finish(1001, s.signin_id)).reason, "unknown_signin", "a sign-in finishes once");

    const device = t.as.requests.find((r) => r.endpoint === "device");
    assert.deepEqual([device.client_id, device.scope, device.resource], ["gas-test", "read", t.mcp.url], "the resource indicator names the server");
    assert.ok(t.as.requests.filter((r) => r.endpoint === "token").every((r) => r.resource === t.mcp.url));

    const got = await t.signin.tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001, session: "s1" });
    assert.equal(got.ok, true, JSON.stringify(got));
    assert.deepEqual(Object.keys(got).sort(), ["access_token", "expires_at", "generation", "ok"]);
    assert.equal(await whoami(t.mcp.url, got.access_token), "alice");
    assert.deepEqual(t.checks.at(-1), { op: "person.check", lease_id: ROOT, server: "docs", session: "s1" });
    assert.deepEqual(t.signin.status(1001).map((r) => [r.server, r.signed_in, r.scope, r.refreshable]), [["docs", true, "read", true]]);
    assert.deepEqual(t.signin.status(1002).map((r) => [r.server, r.signed_in]), [["docs", false]]);
  } finally {
    await t.close();
  }
});

test("a person who refuses at the authorization server is not signed in; a started sign-in is the starter's alone", async () => {
  const t = await setup();
  try {
    const s = await t.signin.start(1001, "docs");
    assert.equal((await t.signin.finish(1002, s.signin_id)).reason, "unknown_signin", "another uid cannot finish it");
    const s2 = await t.signin.start(1001, "docs");
    const done = t.signin.finish(1001, s2.signin_id);
    t.as.deny(s2.user_code);
    assert.equal((await done).reason, "access_denied");
    assert.equal(t.signin.status(1001)[0].signed_in, false);
    assert.equal((await t.signin.start(1001, "nope")).reason, "unknown_server");
  } finally {
    await t.close();
  }
});

test("a sign-in counts toward the limits until its finish ends, a device flow's poll included: four per uid, 32 in all, past the code's expiry while it still polls; a second finish starts no second poll", async () => {
  const clock = { at: Date.now() };
  const t = await setup({ clock });
  const signin = t.make({ minPollMs: 50 });
  const polls = [];
  const poll = async (uid) => {
    const s = await signin.start(uid, "docs");
    assert.equal(s.ok, true, JSON.stringify(s));
    polls.push({ s, done: signin.finish(uid, s.signin_id) });
  };
  try {
    for (let i = 0; i < 4; i += 1) await poll(1001);
    const again = signin.finish(1001, polls[0].s.signin_id);
    assert.equal((await signin.start(1001, "docs")).reason, "too_many_signins", "four polls are four sign-ins under way");
    t.as.deny(polls[0].s.user_code);
    assert.equal((await polls[0].done).reason, "access_denied");
    assert.equal((await again).reason, "unknown_signin", "a sign-in being finished is not finished again");
    await poll(1001);
    for (let uid = 1002; uid <= 1008; uid += 1) for (let i = 0; i < 4; i += 1) await poll(uid);
    assert.equal((await signin.start(1009, "docs")).reason, "too_many_signins", "32 polls are 32 under way");
    clock.at += (polls[0].s.expires_in + 1) * 1000;
    assert.equal((await signin.start(1009, "docs")).reason, "too_many_signins", "a poll counts past its code's expiry until it stops");
    assert.ok((await Promise.all(polls.slice(1).map((p) => p.done))).every((r) => r.reason === "expired"));
    assert.equal((await signin.start(1009, "docs")).ok, true, "a poll that stopped frees its place");
  } finally {
    for (const p of polls) t.as.deny(p.s.user_code);
    await Promise.all(polls.map((p) => p.done));
    await t.close();
  }
});

test("starts made together take their places in the limits before discovery: of eight from one uid at once, four go ahead; a start whose discovery fails gives its place back; of 40 from ten uids at once, 32 go ahead", async () => {
  const t = await setup();
  const fetchFn = oauthFetch();
  let held = Promise.resolve();
  let open;
  let unreachable = false;
  const make = () =>
    t.make({
      fetchFn: async (url, init) => {
        await held;
        if (unreachable) throw new Error("unreachable");
        return fetchFn(url, init);
      },
    });
  // Every start is asked before any discovery may go on; then they all may.
  const burst = async (signin, uids) => {
    held = new Promise((r) => (open = r));
    const asked = uids.map((uid) => signin.start(uid, "docs"));
    open();
    return (await Promise.all(asked)).map((a) => (a.ok ? "ok" : a.reason));
  };
  const times = (n, v) => Array(n).fill(v);
  try {
    assert.deepEqual(await burst(make(), times(8, 1001)), [...times(4, "ok"), ...times(4, "too_many_signins")]);
    const failing = make();
    unreachable = true;
    assert.deepEqual(await burst(failing, times(8, 1002)), [...times(4, "discovery_failed"), ...times(4, "too_many_signins")]);
    unreachable = false;
    assert.deepEqual(await burst(failing, times(4, 1002)), times(4, "ok"), "a start whose discovery failed gave its place back");
    const uids = Array.from({ length: 40 }, (_, i) => 2001 + Math.floor(i / 4));
    assert.deepEqual(await burst(make(), uids), [...times(32, "ok"), ...times(8, "too_many_signins")]);
  } finally {
    await t.close();
  }
});

test("code flow with PKCE: the pasted address must be the redirect, of this sign-in, from the pinned issuer, before the code is exchanged", async () => {
  const t = await setup({ as: { device: false } });
  try {
    const start = async () => {
      const s = await t.signin.start(1001, "docs");
      assert.deepEqual([s.ok, s.flow, s.redirect_uri], [true, "code", "http://127.0.0.1/gas-signin"]);
      const u = new URL(s.authorization_url);
      assert.deepEqual([u.searchParams.get("code_challenge_method"), u.searchParams.get("resource"), u.searchParams.get("scope")], ["S256", t.mcp.url, "read"]);
      const browser = await fetch(`${s.authorization_url}&login=alice`, { redirect: "manual" });
      return { s, landed: new URL(browser.headers.get("location")) };
    };
    let { s, landed } = await start();
    const other = new URL(landed);
    other.host = "127.0.0.1:9";
    assert.equal((await t.signin.finish(1001, s.signin_id, { redirect: other.href })).reason, "redirect_mismatch");
    ({ s, landed } = await start());
    landed.searchParams.set("state", "someone-elses");
    assert.equal((await t.signin.finish(1001, s.signin_id, { redirect: landed.href })).reason, "state_mismatch");
    ({ s, landed } = await start());
    landed.searchParams.set("iss", "https://evil.example/oauth");
    assert.equal((await t.signin.finish(1001, s.signin_id, { redirect: landed.href })).reason, "issuer_mismatch");
    ({ s, landed } = await start());
    assert.equal((await t.signin.finish(1001, s.signin_id, { redirect: "not a url" })).reason, "bad_redirect");
    ({ s, landed } = await start());
    const ok = await t.signin.finish(1001, s.signin_id, { redirect: ` ${landed.href} ` });
    assert.equal(ok.ok, true, JSON.stringify(ok));
    const got = await t.signin.tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001 });
    assert.equal(await whoami(t.mcp.url, got.access_token), "alice");
  } finally {
    await t.close();
  }
});

test("a device flow the authorization server refuses falls back to the code flow", async () => {
  const t = await setup({ as: { deviceError: "unauthorized_client" } });
  try {
    const s = await t.signin.start(1001, "docs");
    assert.deepEqual([s.ok, s.flow], [true, "code"]);
    assert.ok(t.logs.some((l) => /the device flow was refused \(unauthorized_client\); using the code flow/.test(l)));
  } finally {
    await t.close();
  }
});

test("without a client_id the proxy registers a client where the authorization server offers it, once, and keeps it", async () => {
  const t = await setup({ oauth: { client_id: undefined } });
  try {
    await deviceSignin(t, 1001, "alice");
    await deviceSignin(t, 1002, "bob");
    const registered = t.as.requests.filter((r) => r.endpoint === "register");
    assert.equal(registered.length, 1);
    assert.deepEqual([registered[0].token_endpoint_auth_method, registered[0].redirect_uris], ["none", ["http://127.0.0.1/gas-signin"]]);
    assert.ok(registered[0].grant_types.includes("urn:ietf:params:oauth:grant-type:device_code"));
    assert.match(t.store.client("docs").info.client_id, /^dyn_/);
  } finally {
    await t.close();
  }
  const none = await setup({ oauth: { client_id: undefined }, as: { registration: false } });
  try {
    assert.equal((await none.signin.start(1001, "docs")).reason, "no_client");
  } finally {
    await none.close();
  }
});

test("the entry pins the authorization server: a server that lists another, or metadata that names another issuer, is refused", async () => {
  const listed = await setup({ mcp: { listed: ["https://login.elsewhere.example/oauth"] } });
  try {
    const r = await listed.signin.start(1001, "docs");
    assert.equal(r.reason, "authorization_server_not_listed");
    assert.match(r.detail, /login\.elsewhere\.example/);
  } finally {
    await listed.close();
  }
  const issuer = await setup({ as: { issuer: "https://login.elsewhere.example/oauth" }, mcp: { metadata: false } });
  try {
    assert.equal((await issuer.signin.start(1001, "docs")).reason, "issuer_mismatch");
  } finally {
    await issuer.close();
  }
  const bare = await setup({ mcp: { metadata: false } });
  try {
    assert.equal((await bare.signin.start(1001, "docs")).ok, true, "a server without resource metadata signs in at the pinned issuer");
  } finally {
    await bare.close();
  }
});

test("a token goes only to a person entry at its own URL, under a live root whose kernel-named owner is that uid", async () => {
  const t = await setup();
  try {
    await deviceSignin(t, 1001, "alice");
    t.owners.set("root-bob", 1002);
    const ask = (over) => t.signin.tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001, ...over });
    assert.equal((await ask({})).ok, true);
    assert.equal((await ask({ server: "other" })).reason, "not_a_person_server");
    assert.equal((await ask({ url: "https://docs.example/mcp" })).reason, "url_mismatch");
    assert.equal((await ask({ uid: "1001" })).reason, "no_uid");
    assert.equal((await ask({ lease_id: "root-gone" })).reason, "unknown_lease", "the broker's refusal");
    assert.equal((await ask({ lease_id: "root-bob" })).reason, "uid_mismatch", "bob's root is not alice's");
    assert.equal((await ask({ lease_id: "root-bob", uid: 1002 })).reason, "signin_required", "bob has not signed in");
    assert.equal((await t.make({ broker: null }).tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001 })).reason, "no_broker");
  } finally {
    await t.close();
  }
});

test("a token is refreshed once when it expires or the server refused it; a refresh the authorization server refuses means signing in again", async () => {
  const clock = { at: Date.now() };
  const t = await setup({ clock });
  try {
    await deviceSignin(t, 1001, "alice");
    const ask = (over = {}) => t.signin.tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001, ...over });
    const first = await ask();
    const refreshes = () => t.as.requests.filter((r) => r.endpoint === "token" && r.grant_type === "refresh_token").length;
    assert.equal((await ask()).generation, first.generation, "a live token is not refreshed");

    clock.at += 3600 * 1000;
    const aged = await ask();
    assert.notEqual(aged.generation, first.generation);
    assert.equal(refreshes(), 1, "an expiring token is refreshed");
    clock.at = Date.now();

    t.as.revokeAccess(aged.access_token);
    const both = await Promise.all([ask({ stale_generation: aged.generation }), ask({ stale_generation: aged.generation })]);
    assert.equal(refreshes(), 2, "two requests that saw the same 401 refresh once");
    assert.equal(both[0].generation, both[1].generation);
    assert.equal(await whoami(t.mcp.url, both[0].access_token), "alice");
    assert.equal((await ask({ stale_generation: aged.generation })).generation, both[0].generation, "an old 401 does not refresh again");

    t.as.revokeAllFor("alice");
    assert.equal((await ask({ stale_generation: both[0].generation })).reason, "signin_required");
    assert.equal(t.store.get(1001, "docs"), null, "the tokens are forgotten");
    assert.equal((await ask()).reason, "signin_required");
    assert.ok(t.logs.some((l) => /uid 1001 docs: the authorization server refused the refresh \(invalid_grant\); sign in again/.test(l)));
  } finally {
    await t.close();
  }
});

/**
 * uid 1001 signs in as alice and the token expires. A request then refreshes
 * it, and the refresh waits at the authorization server's door while
 * `meanwhile(signin)` runs. Resolves that request's answer.
 */
async function duringRefresh(t, clock, meanwhile) {
  let arrived;
  let release;
  const reached = new Promise((r) => (arrived = r));
  const gate = new Promise((r) => (release = r));
  const fetchFn = oauthFetch();
  const signin = t.make({
    fetchFn: async (url, init = {}) => {
      if (String(init.body ?? "").includes("grant_type=refresh_token")) {
        arrived();
        await gate;
      }
      return fetchFn(url, init);
    },
  });
  await deviceSignin(t, 1001, "alice", signin);
  clock.at += 3600 * 1000;
  const asked = signin.tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001 });
  await reached;
  await meanwhile(signin);
  release();
  return asked;
}

test("a sign-out while a refresh is under way stands: the refresh's tokens are not kept, and the request waiting on it is told to sign in", async () => {
  const clock = { at: Date.now() };
  const t = await setup({ clock });
  try {
    const got = await duringRefresh(t, clock, (signin) => assert.equal(signin.signout(1001, "docs").was_signed_in, true));
    assert.equal(got.reason, "signin_required");
    assert.equal(t.as.requests.filter((r) => r.endpoint === "token" && r.grant_type === "refresh_token").length, 1, "the authorization server answered the refresh");
    assert.equal(t.store.get(1001, "docs"), null, "still signed out");
    assert.equal(new PersonTokenStore(t.store.path).get(1001, "docs"), null, "in the file too");
    assert.ok(t.logs.some((l) => /uid 1001 docs: signed out while a refresh was under way; the refresh is dropped/.test(l)));
  } finally {
    await t.close();
  }
});

test("a new sign-in while a refresh is under way stands: the refresh's tokens do not overwrite it, and the request waiting on the refresh gets the new sign-in's token", async () => {
  const clock = { at: Date.now() };
  const t = await setup({ clock });
  try {
    let fresh;
    const got = await duringRefresh(t, clock, async (signin) => {
      signin.signout(1001, "docs");
      await deviceSignin(t, 1001, "alice-again", signin);
      fresh = t.store.get(1001, "docs");
    });
    assert.equal(t.as.requests.filter((r) => r.endpoint === "token" && r.grant_type === "refresh_token").length, 1, "the authorization server answered the refresh");
    assert.deepEqual([got.ok, got.generation], [true, fresh.generation]);
    assert.deepEqual(t.store.get(1001, "docs"), fresh);
    assert.equal(await whoami(t.mcp.url, got.access_token), "alice-again");
  } finally {
    await t.close();
  }
});

test("a new sign-in while a refresh is under way stands when the authorization server refuses that refresh: it is not forgotten", async () => {
  const clock = { at: Date.now() };
  const t = await setup({ clock });
  try {
    let fresh;
    const got = await duringRefresh(t, clock, async (signin) => {
      signin.signout(1001, "docs");
      await deviceSignin(t, 1001, "alice-again", signin);
      fresh = t.store.get(1001, "docs");
      t.as.revokeAllFor("alice");
    });
    assert.deepEqual([got.ok, got.generation], [true, fresh.generation]);
    assert.deepEqual(t.store.get(1001, "docs"), fresh);
    assert.equal(t.as.requests.filter((r) => r.endpoint === "token" && r.grant_type === "refresh_token").length, 1, "the refresh was sent");
    assert.ok(t.as.accessTokens().every((a) => t.as.introspect(a)?.subject === "alice-again"), "and refused: no token of alice's was issued for it");
  } finally {
    await t.close();
  }
});

test("signing out forgets the person's tokens for that server only", async () => {
  const t = await setup();
  try {
    await deviceSignin(t, 1001, "alice");
    await deviceSignin(t, 1002, "bob");
    assert.deepEqual(t.signin.signout(1001, "docs"), { ok: true, server: "docs", was_signed_in: true });
    assert.deepEqual(t.signin.signout(1001, "docs"), { ok: true, server: "docs", was_signed_in: false });
    assert.equal(t.store.get(1001, "docs"), null);
    assert.ok(t.store.get(1002, "docs"), "bob's stay");
    assert.equal(t.signin.signout(1001, "nope").reason, "unknown_server");
  } finally {
    await t.close();
  }
});

test("no log line carries a token, a code or a verifier", async () => {
  const t = await setup();
  try {
    await deviceSignin(t, 1001, "alice");
    const got = await t.signin.tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001 });
    t.as.revokeAccess(got.access_token);
    await t.signin.tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001, stale_generation: got.generation });
    t.as.revokeAllFor("alice");
    await t.signin.tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001, stale_generation: t.store.get(1001, "docs").generation });
    const secrets = t.as.requests.flatMap((r) => [r.device_code, r.refresh_token, r.code, r.code_verifier]).filter(Boolean);
    const stored = readFileSync(t.store.path, "utf8");
    assert.ok(secrets.length >= 2);
    for (const line of t.logs) {
      for (const s of [...secrets, got.access_token]) assert.ok(!line.includes(s), `log line carries a secret: ${line}`);
      assert.ok(!/at_[0-9a-f]{32}|rt_[0-9a-f]{32}/.test(line), line);
    }
    assert.ok(!stored.includes(got.access_token), "a forgotten token is gone from the store too");
  } finally {
    await t.close();
  }
});

test("the store is one file only this account can open, rewritten whole, and it outlives the proxy", { skip: process.platform === "win32" }, async () => {
  const t = await setup();
  try {
    await deviceSignin(t, 1001, "alice");
    assert.equal(statSync(t.store.path).mode & 0o777, 0o600);
    assert.equal(statSync(join(t.dir, "cred")).mode & 0o777, 0o700);
    const again = new PersonTokenStore(t.store.path);
    assert.equal(again.get(1001, "docs").refresh_token, t.store.get(1001, "docs").refresh_token);
    const restarted = t.make({ store: again });
    assert.equal((await restarted.tokenFor({ server: "docs", url: t.mcp.url, lease_id: ROOT, uid: 1001 })).ok, true);

    const open = join(t.dir, "open");
    mkdirSync(open, { mode: 0o755 });
    chmodSync(open, 0o755);
    assert.throws(() => new PersonTokenStore(join(open, "tokens.json")), /open to other accounts \(mode 755\)/);
    const shared = join(t.dir, "shared");
    mkdirSync(shared, { mode: 0o700 });
    writeFileSync(join(shared, "tokens.json"), '{"version":1,"clients":{},"people":{}}\n', { mode: 0o644 });
    chmodSync(join(shared, "tokens.json"), 0o644);
    assert.throws(() => new PersonTokenStore(join(shared, "tokens.json")), /tokens\.json is open to other accounts/);
  } finally {
    await t.close();
  }
});
