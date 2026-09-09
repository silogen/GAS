#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// H0.1 demo: agreed digest vs loaded file. Mismatch does not start.
// D0 chokepoint is separate (this script still requires verified to run).
// TPM quote is optional (REQUIRE_TPM_QUOTE=1 on Halo).
//
// Usage: ATTESTATION_CHOKEPOINT=verified node policy_digest_demo.mjs [workdir]
// Exit 0 = pass and fail controls both hold.

import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";

import { productionAbortIfUnverified } from "../axis_mcp_connector/src/chokepoint.js";
import {
  digestFile,
  productionAbortIfDigestMismatch,
} from "../shared/policy_digest.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const REQUIRE = join(HERE, "require_policy_digest.sh");

export async function runPolicyDigestDemo({ workdir, env = process.env } = {}) {
  const door = productionAbortIfUnverified(env);
  if (door.abort) {
    throw new Error(
      `door not verified (ATTESTATION_CHOKEPOINT=${door.chokepoint}); demo will not run`,
    );
  }

  const keep = Boolean(workdir);
  const dir = workdir || (await mkdtemp(join(tmpdir(), "policy-digest-")));
  if (keep) await mkdir(dir, { recursive: true });

  const v12 = join(dir, "finance-policy-v12.yaml");
  const v11 = join(dir, "finance-policy-v11.yaml");
  await writeFile(v12, "name: finance-policy\nversion: 12\n");
  await writeFile(v11, "name: finance-policy\nversion: 11\n");
  const agreed = digestFile(v12);

  const pass = productionAbortIfDigestMismatch({
    actualDigest: digestFile(v12),
    expectedDigest: agreed,
    required: true,
  });
  if (pass.abort || !pass.match) {
    throw new Error("passing control: v12 vs agreed v12 must start");
  }

  const fail = productionAbortIfDigestMismatch({
    actualDigest: digestFile(v11),
    expectedDigest: agreed,
    required: true,
  });
  if (!fail.abort || fail.match || fail.reason !== "mismatch") {
    throw new Error("failing control: v11 vs agreed v12 must not start");
  }

  const skipped = productionAbortIfDigestMismatch({
    actualDigest: agreed,
    expectedDigest: "",
    required: true,
  });
  if (!skipped.abort || skipped.reason !== "skipped") {
    throw new Error("missing expected digest must be skipped abort when required");
  }

  let tpmQuoted = false;
  const bashProbe = spawnSync("bash", ["-c", "echo ok"], { encoding: "utf8" });
  if (bashProbe.status === 0) {
    const shellPass = spawnSync("bash", [REQUIRE], {
      env: {
        ...process.env,
        ...env,
        POLICY_FILE: v12,
        EXPECTED_POLICY_DIGEST: agreed,
        POLICY_DIGEST_REQUIRED: "1",
        REQUIRE_TPM_QUOTE: env.REQUIRE_TPM_QUOTE || "0",
      },
      encoding: "utf8",
    });
    if (shellPass.status !== 0) {
      throw new Error(`require_policy_digest.sh v12 failed: ${shellPass.stderr}`);
    }
    tpmQuoted = /tpm-quote] OK/.test(shellPass.stderr || "");

    const shellFail = spawnSync("bash", [REQUIRE], {
      env: {
        ...process.env,
        ...env,
        POLICY_FILE: v11,
        EXPECTED_POLICY_DIGEST: agreed,
        POLICY_DIGEST_REQUIRED: "1",
        REQUIRE_TPM_QUOTE: "0",
      },
      encoding: "utf8",
    });
    if (shellFail.status === 0) {
      throw new Error("require_policy_digest.sh v11 must abort");
    }
  }

  return {
    dir,
    keep,
    agreed,
    passReason: pass.reason,
    failReason: fail.reason,
    tpmQuoted,
  };
}

async function main() {
  const keepDir = process.argv[2];
  const out = await runPolicyDigestDemo({ workdir: keepDir, env: process.env });
  console.log("policy digest: PASS");
  console.log("  D0 = Bash door (unchanged)");
  console.log("  H0 = agreed digest vs loaded file; mismatch does not start");
  console.log(`  agreed: ${out.agreed}`);
  console.log(`  pass control: ${out.passReason}`);
  console.log(`  fail control: ${out.failReason}`);
  console.log(`  tpm quote this run: ${out.tpmQuoted}`);
  console.log(`  artifacts: ${out.dir}`);
  if (!out.keep) await rm(out.dir, { recursive: true, force: true });
}

function invokedAsMain() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
  } catch {
    return false;
  }
}

if (invokedAsMain()) {
  main().catch((e) => {
    console.error("policy digest: FAIL", e.message || e);
    process.exit(1);
  });
}
