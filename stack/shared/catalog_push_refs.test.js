// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A github egress item's `refs` (catalog.js): the branches a push may name
// besides `ref`, as one pattern under `agent/`. It never reaches `main`, and
// it needs the whole pinned dest.

import { test } from "node:test";
import assert from "node:assert/strict";

import { isPushRefsPattern, normalizeEgress, pushRefsAllow } from "./catalog.js";

const DEST = { audience: "github", scopes: ["repo.push"], repo: "amd/catalog", remote: "origin", ref: "main", repository_id: 99 };

test("a github item's refs: agent/* or a deeper prefix, kept as written", () => {
  for (const refs of ["agent/*", "agent/fixes/*", "agent/a_b.c-d/*"]) {
    const [item] = normalizeEgress([{ ...DEST, refs }]);
    assert.equal(item.refs, refs);
    assert.deepEqual(normalizeEgress([item]), [item], "normalizing twice changes nothing");
  }
  const [none] = normalizeEgress([DEST]);
  assert.equal(Object.hasOwn(none, "refs"), false, "no refs, one ref, as before");
});

test("a refs value that is not a pattern under agent/ is refused at load", () => {
  for (const refs of [
    "*",
    "main",
    "agent",
    "agent/",
    "agent/x",
    "agent/**",
    "agent/x*",
    "agent/*/*",
    "feature/*",
    "users/*",
    "refs/heads/agent/*",
    "agent/../main/*",
    "agent/.hidden/*",
    "agent/x.lock/*",
    "agent//*",
    " agent/*",
    ["agent/*"],
    7,
  ]) {
    assert.throws(() => normalizeEgress([{ ...DEST, refs }]), /catalog github refs/, JSON.stringify(refs));
    assert.equal(isPushRefsPattern(refs), false, JSON.stringify(refs));
  }
});

test("refs may stand before the dest is pinned, but not beside part of one", () => {
  assert.deepEqual(normalizeEgress([{ audience: "github", refs: "agent/*" }]), [{ audience: "github", scopes: [], refs: "agent/*" }]);
  const { ref: _ref, ...noRef } = DEST;
  assert.throws(() => normalizeEgress([{ ...noRef, refs: "agent/*" }]), /needs repo, remote, ref, and repository_id/);
});

test("pushRefsAllow: one more plain branch path under the prefix, nothing else", () => {
  for (const ref of ["agent/fix-1", "agent/fix_1.2", "agent/a/b", "agent/Issue-42"]) {
    assert.equal(pushRefsAllow("agent/*", ref), true, ref);
  }
  assert.equal(pushRefsAllow("agent/fixes/*", "agent/fixes/one"), true);
  for (const ref of [
    "main",
    "agent",
    "agent/",
    "agent/x/",
    "agentx/y",
    "agent/../main",
    "agent/.hidden",
    "agent/x.lock",
    "agent//x",
    "agent/x y",
    "agent/x:main",
    "HEAD:agent/x",
    "refs/heads/agent/x",
    "agent/@{1}",
    `agent/${"a".repeat(250)}`,
    "",
    null,
  ]) {
    assert.equal(pushRefsAllow("agent/*", ref), false, String(ref));
  }
  assert.equal(pushRefsAllow("agent/fixes/*", "agent/other"), false, "a deeper pattern does not allow its parent's branches");
  assert.equal(pushRefsAllow("feature/*", "feature/x"), false, "a pattern outside agent/ allows nothing");
  assert.equal(pushRefsAllow(undefined, "agent/x"), false);
});
