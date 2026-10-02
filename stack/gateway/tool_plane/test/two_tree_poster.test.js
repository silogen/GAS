// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// D4 poster: revoke one delegated branch; only that branch stops at next check.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runTwoTreePoster } from "../../../scripts/two_tree_poster.mjs";

test("two-tree poster refuses to run without a verified door", async () => {
  await assert.rejects(
    () => runTwoTreePoster({ env: {} }),
    /door not verified/,
  );
});

test("two-tree poster: revoke(L-A) refuses L-A-child; L-B still runs", async () => {
  const dir = await mkdtemp(join(tmpdir(), "two-tree-poster-test-"));
  try {
    const out = await runTwoTreePoster({
      workdir: dir,
      env: { ATTESTATION_CHOKEPOINT: "verified" },
    });
    assert.ok(out.refuseRows >= 2);
    assert.ok(out.siblingAllowRows >= 2);
    assert.match(out.query, /reason=lease_revoked/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
