// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runStateIsolationDemo } from "../../../scripts/state_isolation_demo.mjs";

test("state isolation demo refuses to run without a verified door", async () => {
  await assert.rejects(
    () => runStateIsolationDemo({ env: {} }),
    /door not verified/,
  );
});

test("state isolation: A leftover is unnameable to B; sibling share refuses", async () => {
  const dir = await mkdtemp(join(tmpdir(), "state-isolation-test-"));
  try {
    const out = await runStateIsolationDemo({
      workdir: dir,
      env: { ATTESTATION_CHOKEPOINT: "verified" },
    });
    assert.equal(out.leftoverUnnameable, true);
    assert.ok(out.siblingRefuse >= 2);
    assert.match(out.query, /reason=cross_lease_state/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
