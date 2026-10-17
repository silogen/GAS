// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  digestFile,
  digestsMatch,
  productionAbortIfDigestMismatch,
} from "../../../shared/policy_digest.js";
import { runPolicyDigestDemo } from "../../../scripts/policy_digest_demo.mjs";

test("digestFile is stable sha256 and mismatch is abort", async () => {
  const dir = await mkdtemp(join(tmpdir(), "policy-digest-unit-"));
  try {
    const p = join(dir, "p.yaml");
    await writeFile(p, "version: 12\n");
    const d = digestFile(p);
    assert.match(d, /^sha256:[0-9a-f]{64}$/);
    assert.equal(digestsMatch(d, d), true);
    assert.equal(digestsMatch(d, d.slice("sha256:".length)), true);
    const bad = productionAbortIfDigestMismatch({
      actualDigest: d,
      expectedDigest: "sha256:" + "0".repeat(64),
      required: true,
    });
    assert.equal(bad.abort, true);
    assert.equal(bad.reason, "mismatch");
    const skip = productionAbortIfDigestMismatch({
      actualDigest: d,
      expectedDigest: "",
      required: false,
    });
    assert.equal(skip.abort, false);
    assert.equal(skip.reason, "skipped");
    const crlf = join(dir, "crlf.yaml");
    await writeFile(crlf, "version: 12\r\n");
    assert.equal(digestFile(crlf), d);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("policy digest demo refuses to run without a verified door", async () => {
  await assert.rejects(
    () => runPolicyDigestDemo({ env: {} }),
    /door not verified/,
  );
});

test("policy digest demo: v12 admits, v11 does not start", { skip: process.platform === "win32" && "the demo is a bash script" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "policy-digest-demo-"));
  try {
    const out = await runPolicyDigestDemo({
      workdir: dir,
      env: { ATTESTATION_CHOKEPOINT: "verified" },
    });
    assert.equal(out.passReason, "ok");
    assert.equal(out.failReason, "mismatch");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
