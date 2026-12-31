#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a desk built from this tree measures at start, for IT to pin on the
// witness (witness-admin pin --pins <this output>).
//
//   attestation_pins.mjs [--stack <dir>] [--policies <dir>] [--rules <file>]
//
// --stack is the stack/ folder of a trusted copy: a checkout at the released
// commit, or an unpacked release tarball whose SHA256SUMS and provenance IT
// verified (gh attestation verify). --policies is the AXIS policy folder the
// desk runs with (default: that copy's platforms/halo), --rules its admission
// rules (ADMISSION_RULES; default: that copy's). The catalog is not pinned
// here: the witness accepts a catalog a manifest signed under the authority
// anchors IT pins with --anchors.

import { resolve } from "node:path";
import { parseArgs } from "node:util";

import { STACK_DIR, codeDigest, policyDigest } from "../broker/attestation.js";
import { policyDir } from "../shared/envelope_policy.js";
import { leaseLimitsPath } from "../shared/lease_limits.js";
import { digestFile } from "../shared/policy_digest.js";

const { values: opts } = parseArgs({ options: { stack: { type: "string" }, policies: { type: "string" }, rules: { type: "string" } } });
const stackDir = resolve(opts.stack || STACK_DIR);
const env = {
  AXIS_POLICY_DIR: resolve(opts.policies || resolve(stackDir, "platforms/halo")),
  ADMISSION_RULES: resolve(opts.rules || resolve(stackDir, "platforms/halo/admission-rules.yaml")),
};
const code = codeDigest(stackDir);
process.stdout.write(
  `${JSON.stringify(
    {
      code: code.digest,
      axis_policy: policyDigest(env),
      lease_limits: digestFile(leaseLimitsPath(policyDir(env))),
      files: code.files,
      stack: stackDir,
    },
    null,
    2,
  )}\n`,
);
