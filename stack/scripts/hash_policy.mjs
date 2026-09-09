#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Print sha256:<hex> of a policy/gateway file. --check exits 1 on mismatch.

import { digestFile, productionAbortIfDigestMismatch } from "../shared/policy_digest.js";

if (process.argv[2] === "--check") {
  const path = process.argv[3];
  const expected = process.argv[4] || process.env.EXPECTED_POLICY_DIGEST;
  if (!path) {
    console.error("usage: hash_policy.mjs --check <file> [expected]");
    process.exit(2);
  }
  const actual = digestFile(path);
  process.stdout.write(actual + "\n");
  const r = productionAbortIfDigestMismatch({
    actualDigest: actual,
    expectedDigest: expected,
    required: true,
  });
  if (r.abort) {
    console.error(
      `[policy-digest] ${r.reason} actual=${r.actual} expected=${r.expected || "empty"}`,
    );
    process.exit(1);
  }
  process.exit(0);
}

const path = process.argv[2];
if (!path) {
  console.error("usage: hash_policy.mjs <file>");
  process.exit(2);
}
process.stdout.write(digestFile(path) + "\n");
