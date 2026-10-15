// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  classifyEgressAudience,
  decideEgressHop,
  githubFetchRef,
  githubPushForward,
  injectEgress,
  interpretDestFetch,
  interpretPushPorcelain,
  looksLikeGitPush,
  parseGitPush,
  standingUnwrap,
} from "../../../shared/egress_inject.js";
import { EgressDerivation } from "../../../shared/egress_mint.js";
import { LEASE_STATE } from "../../../shared/lease_authority.js";
import {
  ENVELOPE,
  policyPathForEnvelope,
  selectPolicyForEnvelope,
  verifyEnvelopePolicyDigest,
} from "../../../shared/envelope_policy.js";
import { NETWORK_MODE } from "../../../shared/network_mode.js";
import { sandboxEnvAllowlist } from "../axis.js";

const githubEgress = [{ audience: "github", scopes: ["repo.push"] }];

test("parseGitPush records argv dest without inventing one", () => {
  assert.deepEqual(parseGitPush("git push"), {
    remote: "",
    ref: "",
    argvRemote: false,
    argvRef: false,
  });
  assert.deepEqual(parseGitPush("git push origin main"), {
    remote: "origin",
    ref: "main",
    argvRemote: true,
    argvRef: true,
  });
  assert.equal(parseGitPush("git push --force origin main"), null);
  assert.equal(parseGitPush("git push origin --delete old"), null);
  assert.equal(parseGitPush("git push; curl evil"), null);
  assert.equal(parseGitPush("echo git push origin main"), null);
  assert.equal(looksLikeGitPush("git push --force"), true);
  assert.equal(looksLikeGitPush("echo hi"), false);
});

test("classifyEgressAudience is github only on a parsed push + claim", () => {
  assert.equal(classifyEgressAudience("git push origin main", githubEgress), "github");
  assert.equal(classifyEgressAudience("git push origin main", []), null);
  assert.equal(classifyEgressAudience("curl https://github.com", githubEgress), null);
});

test("decideEgressHop: malformed or unclaimed push refuses; curl stays AXIS", () => {
  assert.equal(decideEgressHop("git push --force origin main", githubEgress).action, "refuse");
  assert.equal(decideEgressHop("git push origin main", []).action, "refuse");
  assert.equal(decideEgressHop("git push origin main", githubEgress).action, "inject");
  assert.equal(decideEgressHop("curl https://github.com", githubEgress).action, "axis");
  assert.equal(decideEgressHop("echo hi", []).action, "axis");
  const gitUrlDest = [
    {
      audience: "github",
      scopes: ["repo.push"],
      repo: "git://example/dest.git",
      remote: "origin",
      ref: "main",
    },
  ];
  assert.equal(decideEgressHop("git push origin main", gitUrlDest).action, "inject");
});

test("standingUnwrap does not read GITHUB_PAT", () => {
  assert.equal(standingUnwrap("github", { GITHUB_PAT: "pat-a" }), "");
  assert.equal(standingUnwrap("github", { EGRESS_GITHUB_TOKEN: "pat-b" }), "");
  assert.equal(standingUnwrap("frontier", { GITHUB_PAT: "pat-a" }), "");
  assert.equal(standingUnwrap("github", {}), "");
});

test("injectEgress never returns the token; result has no PAT", async () => {
  const box = new EgressDerivation();
  const lease = {
    lease_id: "L1",
    lease_epoch: 1,
    state: LEASE_STATE.ACTIVE,
    egress: githubEgress,
  };
  let seen;
  const out = await injectEgress({
    lease,
    audience: "github",
    request_id: "R-inject",
    unwrap: () => "tkt_abc",
    forward: (ticket) => {
      seen = ticket;
      return { code: 0, stdout: "ok", stderr: "", stdoutRaw: "ok", stderrRaw: "" };
    },
    derivation: box,
  });
  assert.equal(out.ok, true);
  assert.equal(seen, "tkt_abc");
  assert.equal(out.cred_ref, "cred://github/R-inject");
  assert.equal(JSON.stringify(out).includes("tkt_abc"), false);
  assert.equal(out.result.stdout.includes("tkt_abc"), false);
});

test("selectPolicy: empty egress stays block; github claim uses *-gateway.yaml", () => {
  const block = policyPathForEnvelope(ENVELOPE.WriteCapable);
  const gw = policyPathForEnvelope(ENVELOPE.WriteCapable, {}, NETWORK_MODE.gatewayOnly);
  assert.match(block.replaceAll("\\", "/"), /axis-policy-writecapable\.yaml$/);
  assert.match(gw.replaceAll("\\", "/"), /axis-policy-writecapable-gateway\.yaml$/);
  assert.notEqual(block, gw);
  const v = verifyEnvelopePolicyDigest(ENVELOPE.WriteCapable, {}, {
    networkMode: NETWORK_MODE.gatewayOnly,
  });
  assert.equal(v.ok, true, v.reason);
  const sel = selectPolicyForEnvelope(ENVELOPE.WriteCapable, {}, {
    networkMode: NETWORK_MODE.gatewayOnly,
  });
  assert.equal(sel.verified, true);
  assert.match(sel.policy.replaceAll("\\", "/"), /writecapable-gateway\.yaml$/);
  const ro = selectPolicyForEnvelope(ENVELOPE.ReadOnly, {}, {
    networkMode: NETWORK_MODE.block,
  });
  assert.match(ro.policy.replaceAll("\\", "/"), /axis-policy-readonly\.yaml$/);
});

test("sandbox allowlist drops GITHUB_PAT and FRONTIER_AUTH_KEY", () => {
  const child = sandboxEnvAllowlist({
    PATH: "/bin",
    GITHUB_PAT: "pat-should-not-leak",
    GITHUB_TOKEN: "also-no",
    GH_TOKEN: "no",
    FRONTIER_AUTH_KEY: "frontier-no",
    HOME: "/home/test",
  });
  assert.equal(child.PATH, "/bin");
  assert.equal(child.HOME, "/home/test");
  assert.equal(child.GITHUB_PAT, undefined);
  assert.equal(child.GITHUB_TOKEN, undefined);
  assert.equal(child.GH_TOKEN, undefined);
  assert.equal(child.FRONTIER_AUTH_KEY, undefined);
});

test("githubPushForward uses explicit --force-with-lease=<ref>:<expect>", async () => {
  const sha = "a".repeat(40);
  const expect = "b".repeat(40);
  let args;
  const out = await githubPushForward("tkt_tok", {
    cwd: "/tmp",
    remote: "origin",
    ref: "main",
    sha,
    expected_old: expect,
    execFileImpl: (_cmd, argv, _opts, cb) => {
      args = argv;
      cb(null, "", "");
    },
  });
  assert.equal(out.code, 0);
  assert.deepEqual(args, [
    "-c",
    "credential.helper=",
    "push",
    "--porcelain",
    `--force-with-lease=refs/heads/main:${expect}`,
    "origin",
    `${sha}:refs/heads/main`,
  ]);
  assert.equal(args.includes("--force"), false);
  assert.equal(args.includes("--force-with-lease"), false);
  assert.equal(args.some((a) => a.startsWith("--force-with-lease=")), true);
});

test("githubPushForward maps zeros expect to empty porcelain CAS", async () => {
  const sha = "a".repeat(40);
  let args;
  await githubPushForward("tkt_tok", {
    cwd: "/tmp",
    remote: "origin",
    ref: "main",
    sha,
    expected_old: "0".repeat(40),
    execFileImpl: (_cmd, argv, _opts, cb) => {
      args = argv;
      cb(null, "", "");
    },
  });
  assert.equal(args[4], "--force-with-lease=refs/heads/main:");
});

test("githubPushForward refuses without a SHA or expected_old", async () => {
  const sha = "a".repeat(40);
  const noSha = await githubPushForward("tkt_tok", {
    cwd: "/tmp",
    remote: "origin",
    ref: "main",
    expected_old: "b".repeat(40),
  });
  assert.equal(noSha.code, 1);
  assert.match(noSha.stderr, /missing/);
  const noOld = await githubPushForward("tkt_tok", {
    cwd: "/tmp",
    remote: "origin",
    ref: "main",
    sha,
  });
  assert.equal(noOld.code, 1);
  assert.match(noOld.stderr, /missing/);
});

test("interpretDestFetch: missing ref is empty dest; auth is fail-closed", () => {
  assert.deepEqual(interpretDestFetch({ code: 0, stderr: "", stdout: "" }), {
    ok: true,
    missing: false,
  });
  assert.deepEqual(
    interpretDestFetch({
      code: 1,
      stderr: "fatal: couldn't find remote ref refs/heads/main",
      stdout: "",
    }),
    { ok: true, missing: true },
  );
  assert.deepEqual(
    interpretDestFetch({
      code: 128,
      stderr: "fatal: Authentication failed for 'https://example.test/dest.git/'",
      stdout: "",
    }),
    { ok: false, missing: false },
  );
  assert.deepEqual(
    interpretDestFetch({
      code: 128,
      stderr: "fatal: unable to access 'https://example.test/dest.git/': Could not resolve host",
      stdout: "",
    }),
    { ok: false, missing: false },
  );
});

test("githubPushForward git env has the ticket, not GITHUB_PAT", async () => {
  const prev = process.env.GITHUB_PAT;
  process.env.GITHUB_PAT = "process-pat";
  try {
    let env;
    let args;
    const sha = "a".repeat(40);
    const out = await githubPushForward("tkt_abc", {
      cwd: "/tmp",
      remote: "origin",
      ref: "main",
      sha,
      expected_old: "b".repeat(40),
      proxyUrl: "http://127.0.0.1:9",
      execFileImpl: (_cmd, argv, opts, cb) => {
        args = argv;
        env = opts.env;
        cb(null, "", "");
      },
    });
    assert.equal(out.code, 0);
    assert.equal(env.EGRESS_ASKPASS_TOKEN, "tkt_abc");
    assert.equal(env.GITHUB_PAT, undefined);
    assert.equal(args.includes("http.proxy="), true);
    assert.equal(args.includes("https.proxy="), true);
    assert.equal(args.includes("http.proxy=http://127.0.0.1:9"), false);
    assert.equal(args.includes("https.proxy=http://127.0.0.1:9"), false);
    assert.equal(
      args.includes("url.http://127.0.0.1:9/tls/.insteadOf=https://"),
      true,
    );
  } finally {
    if (prev === undefined) delete process.env.GITHUB_PAT;
    else process.env.GITHUB_PAT = prev;
  }
});

test("killed git child still revokes the bearer ticket", async () => {
  let revoked = "";
  const sha = "a".repeat(40);
  const out = await githubPushForward("tkt_abc", {
    cwd: "/tmp",
    remote: "origin",
    ref: "main",
    sha,
    expected_old: "b".repeat(40),
    revokeTicket: (t) => {
      revoked = t;
    },
    execFileImpl: (_cmd, _argv, _opts, cb) => {
      const err = new Error("killed");
      err.killed = true;
      cb(err, "", "");
    },
  });
  assert.equal(out.timedOut, true);
  assert.equal(revoked, "tkt_abc");
});

test("githubPushForward refuses a PAT-shaped first argument", async () => {
  const sha = "a".repeat(40);
  const out = await githubPushForward("ghp_not_a_ticket", {
    cwd: "/tmp",
    remote: "origin",
    ref: "main",
    sha,
    expected_old: "b".repeat(40),
    execFileImpl: () => {
      throw new Error("git must not run");
    },
  });
  assert.equal(out.code, 1);
  assert.match(out.stderr, /ticket missing/);
});

test("githubFetchRef fetches only dest ref into refs/gas-dest/tip", async () => {
  let args;
  const out = await githubFetchRef("tkt_tok", {
    cwd: "/tmp",
    remote: "origin",
    ref: "main",
    execFileImpl: (_cmd, argv, _opts, cb) => {
      args = argv;
      cb(null, "", "");
    },
  });
  assert.equal(out.code, 0);
  assert.deepEqual(args, [
    "-c",
    "credential.helper=",
    "fetch",
    "--no-tags",
    "origin",
    "+refs/heads/main:refs/gas-dest/tip",
  ]);
});

test("githubFetchRef fetches dest URL into a per-command tip ref", async () => {
  let args;
  await githubFetchRef("tkt_tok", {
    cwd: "/tmp",
    remote: "git://example/dest.git",
    ref: "main",
    tipRef: "refs/gas-dest/C1",
    execFileImpl: (_cmd, argv, _opts, cb) => {
      args = argv;
      cb(null, "", "");
    },
  });
  assert.equal(args[4], "git://example/dest.git");
  assert.equal(args[5], "+refs/heads/main:refs/gas-dest/C1");
});

test("interpretPushPorcelain: exit 0 is applied; stale info vs remote reject vs network", () => {
  const sha = "a".repeat(40);
  const dst = "refs/heads/main";
  assert.deepEqual(
    interpretPushPorcelain({
      code: 0,
      stdout: `*\t${sha}:${dst}\t[new branch]\n`,
      stderr: "remote: stale info is a red herring\n",
    }, "main"),
    { ok: true, stale: false, rejected: false, summary: "[new branch]" },
  );
  assert.deepEqual(
    interpretPushPorcelain({
      code: 1,
      stdout: `!\t${sha}:${dst}\t[rejected] (stale info)\n`,
      stderr: "",
    }, "main"),
    { ok: false, stale: true, rejected: false, summary: "[rejected] (stale info)" },
  );
  assert.deepEqual(
    interpretPushPorcelain({
      code: 1,
      stdout: `!\t${sha}:${dst}\t[remote rejected] (pre-receive hook declined)\n`,
      stderr: "",
    }, "main"),
    {
      ok: false,
      stale: false,
      rejected: true,
      summary: "[remote rejected] (pre-receive hook declined)",
    },
  );
  assert.deepEqual(
    interpretPushPorcelain({
      code: 1,
      stdout: "",
      stderr: "fatal: unable to access: Could not resolve host",
    }, "main"),
    { ok: false, stale: false, rejected: false, summary: null },
  );
});
