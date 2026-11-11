// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { appendFile, cp, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, win32 } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { pinPath, vendoredProblems } from "./vendored.mjs";

test("files are named as SHA256SUMS names them, with / on Windows too", () => {
  assert.equal(pinPath("C:\\gas\\defenseclaw", "C:\\gas\\defenseclaw\\fixtures\\smoke.jsonl", win32), "fixtures/smoke.jsonl");
  assert.equal(pinPath("/gas/defenseclaw", "/gas/defenseclaw/fixtures/smoke.jsonl"), "fixtures/smoke.jsonl");
});

const ROOT = fileURLToPath(new URL("./defenseclaw/", import.meta.url));

test("the vendored DefenseClaw files match SHA256SUMS and their manifests", async () => {
  assert.deepEqual(await vendoredProblems(ROOT), []);
});

test("an edited, added or removed vendored file is refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gas-vendored-"));
  try {
    await cp(ROOT, dir, { recursive: true });
    await appendFile(join(dir, "fixtures/smoke.jsonl"), '{"id":"extra"}\n');
    await writeFile(join(dir, "fixtures/extra.jsonl"), "{}\n");
    await rm(join(dir, "security_suite/toolcall/corpus.jsonl"));
    const outside = await mkdtemp(join(tmpdir(), "gas-vendored-outside-"));
    await writeFile(join(outside, "cases.jsonl"), "{}\n");
    await symlink(join(outside, "cases.jsonl"), join(dir, "fixtures/linked.jsonl"));
    await mkdir(join(dir, "extra"));
    await symlink(outside, join(dir, "extra/dir"));
    const problems = await vendoredProblems(dir);
    assert.ok(problems.includes("fixtures/smoke.jsonl differs from SHA256SUMS"), problems.join("; "));
    assert.ok(problems.includes("fixtures/smoke.jsonl differs from its manifest's output_sha256"), problems.join("; "));
    assert.ok(problems.includes("fixtures/smoke.jsonl has 16 cases, its manifest says 15"), problems.join("; "));
    assert.ok(problems.includes("fixtures/extra.jsonl is not in SHA256SUMS"), problems.join("; "));
    assert.ok(problems.includes("security_suite/toolcall/corpus.jsonl is in SHA256SUMS and missing"), problems.join("; "));
    assert.ok(problems.includes("fixtures/linked.jsonl is a symbolic link"), problems.join("; "));
    assert.ok(problems.includes("extra/dir is a symbolic link"), problems.join("; "));
    await rm(outside, { recursive: true, force: true });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
