// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Test fixture: a copy of the platform's catalog and policies with their pins
// in a temp folder, a signing key, trust anchors naming it, and an authority
// manifest signed over the copy.

import { appendFileSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { forgetAuthority } from "./authority_manifest.js";
import { defaultCatalogPath } from "./catalog.js";
import { policyDir } from "./envelope_policy.js";
import { digestFile } from "./policy_digest.js";
import { newKey, signFiles } from "../scripts/sign_authority_manifest.mjs";

const POLICY_FILES = ["axis-policy-readonly", "axis-policy-execlocal", "axis-policy-writecapable", "axis-capabilities", "lease-limits"];
export const TEST_KEY_ID = "gas-test-key";

export function authorityFixture(t, { version = 1, minVersion = null } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "gas-authority-"));
  const policies = join(dir, "policies");
  mkdirSync(policies);
  for (const stem of POLICY_FILES) {
    for (const ext of [".yaml", ".digest"]) copyFileSync(join(policyDir({}), stem + ext), join(policies, stem + ext));
  }
  const catalog = join(dir, "catalog.json");
  copyFileSync(defaultCatalogPath(), catalog);
  copyFileSync(defaultCatalogPath().replace(/\.json$/, ".digest"), join(dir, "catalog.digest"));
  const { keyPath, anchorsPath } = newKey(join(dir, "keys"), TEST_KEY_ID);
  if (minVersion != null) {
    const anchors = JSON.parse(readFileSync(anchorsPath, "utf8"));
    writeFileSync(anchorsPath, JSON.stringify({ ...anchors, min_version: minVersion }));
  }
  const manifest = join(dir, "authority.manifest.json");
  const env = { AXIS_POLICY_DIR: policies, AXIS_CATALOG: catalog, GAS_AUTHORITY_MANIFEST: manifest, GAS_AUTHORITY_ANCHORS: anchorsPath };
  const sign = ({ version: v, out = manifest, createdBy = "authority-test" }) =>
    signFiles(env, { keyPath, keyId: TEST_KEY_ID, version: v, out, createdBy });
  sign({ version });
  t.after(() => {
    forgetAuthority();
    rmSync(dir, { recursive: true, force: true });
  });
  return {
    dir,
    policies,
    catalog,
    manifest,
    keyPath,
    anchorsPath,
    env,
    sign,
    policy: (stem) => join(policies, `${stem}.yaml`),
    /** Change a file and rewrite its .digest pin to match, as anyone who can write the one can. */
    tamper(path, text = "# edited\n") {
      appendFileSync(path, text);
      writeFileSync(path.replace(/\.(ya?ml|json)$/, ".digest"), `${digestFile(path)}\n`);
      return digestFile(path);
    },
    /** The same for the catalog, through an edit of its rows. */
    tamperCatalog(edit) {
      const doc = JSON.parse(readFileSync(catalog, "utf8"));
      edit(doc);
      writeFileSync(catalog, `${JSON.stringify(doc, null, 2)}\n`);
      writeFileSync(join(dir, "catalog.digest"), `${digestFile(catalog)}\n`);
      return digestFile(catalog);
    },
  };
}
