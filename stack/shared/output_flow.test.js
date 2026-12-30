// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";

import { policyPathForEnvelope } from "./envelope_policy.js";
import { outputFlow, outputMayShow, readScope } from "./output_flow.js";

const scopeOf = (envelope) => readScope(parseYaml(readFileSync(policyPathForEnvelope(envelope, {}), "utf8")));
const SHOWN = { to_model: "shown", by: "read_scope" };

function withEnv(fn) {
  const dir = mkdtempSync(join(tmpdir(), "output-flow-"));
  try {
    return fn({ AUDIT_DB: join(dir, "audit.db") });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("the shipped policies: ReadOnly and ExecuteLocal read the same, and rocm's /opt/rocm is public", () => {
  const ro = scopeOf("ReadOnly");
  const ex = scopeOf("ExecuteLocal");
  assert.ok(ro.reads.has("{workspace}") && ex.reads.has("{workspace}"), "a read-only workspace is still read");
  assert.deepEqual(outputMayShow({ turn: ro, row: ex }), SHOWN);
  assert.deepEqual(outputMayShow({ turn: ex, row: ro }), SHOWN);

  withEnv((env) => {
    const investigation = { envelope: "ReadOnly", axis: [] };
    const testing = { envelope: "ExecuteLocal", axis: ["rocm"] };
    assert.deepEqual(outputFlow({ turnLineage: investigation, rowLineage: testing }, env), SHOWN, "Testing's pytest output reaches an Investigation turn");
    assert.deepEqual(outputFlow({ turnLineage: testing, rowLineage: investigation }, env), SHOWN);
  });
  assert.deepEqual(
    outputMayShow({ turn: ro, row: { ...ex, reads: new Set([...ex.reads, "/opt/rocm"]) } }),
    { to_model: "hidden", reason: "reads_more" },
    "/opt/rocm not declared public: Testing reads more",
  );
  assert.deepEqual(outputMayShow({ turn: ro, row: { ...ex, reads: new Set([...ex.reads, "/opt/rocm/lib"]) }, publicPaths: ["/opt/rocm"] }), SHOWN);
});

test("output stays hidden when the row reads more, has egress, an open network or another project", () => {
  const ro = scopeOf("ReadOnly");
  const hidden = (reason) => ({ to_model: "hidden", reason });
  assert.deepEqual(outputMayShow({ turn: ro, row: { ...ro, reads: new Set([...ro.reads, "/home/alice"]) } }), hidden("reads_more"));
  assert.deepEqual(outputMayShow({ turn: ro, row: { ...ro, reads: new Set([...ro.reads, "/dev/kfd"]) } }), hidden("reads_more"), "a device is never public");
  const deny = new Set(ro.deny);
  deny.delete("~/.ssh");
  assert.deepEqual(outputMayShow({ turn: ro, row: { ...ro, deny } }), hidden("reads_more"), "it does not deny what the turn's lease does");
  assert.deepEqual(outputMayShow({ turn: ro, row: ro, egress: [{ audience: "web" }] }), hidden("egress"));
  assert.deepEqual(outputMayShow({ turn: ro, row: { ...ro, network: "allow" } }), hidden("network"));
  assert.deepEqual(outputMayShow({ turn: ro, row: ro, sameProject: false }), hidden("project"));

  withEnv((env) => {
    const turnLineage = { envelope: "ReadOnly", axis: [] };
    assert.deepEqual(outputFlow({ turnLineage, rowLineage: { envelope: "ReadOnly", axis: [], egress: [{ audience: "web" }] } }, env), hidden("egress"));
    assert.deepEqual(outputFlow({ turnLineage, rowLineage: { envelope: "ExecuteLocal", axis: [] }, turnProject: "local", rowProject: "publish" }, env), hidden("project"));
    assert.deepEqual(
      outputFlow({ turnLineage, rowLineage: { envelope: "ExecuteLocal", axis: [] } }, { ...env, AXIS_POLICY_DIR: join(tmpdir(), "no-such-policies") }),
      hidden("policy_unverified"),
      "no policy to compare: hidden",
    );
  });
});
