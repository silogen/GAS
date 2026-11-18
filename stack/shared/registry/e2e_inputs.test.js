// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What scripts/registry_hop_e2e.mjs takes for granted before it boots a VM:
// its catalogs load, its two rules refuse and hold only their own names, and
// none of Halo's rules stops the hop's own commands or the network try, which
// AXIS, not the policy, has to stop.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { AmdRulesAdmission } from "../admission/amd_rules.js";
import { loadCatalogFile } from "../catalog.js";
import { FACTS_COMMAND, installCommand } from "./hop.js";
import { IMPORT_REQUESTS, NETWORK_TRY, PIP, registryRow, writeCatalog, writeRules } from "../../scripts/registry_hop_e2e.mjs";

const HALO = fileURLToPath(new URL("../../platforms/halo/", import.meta.url));

test("the registry hop e2e's catalogs load, and its rules refuse and hold its own two names but none of the hop's commands", async () => {
  const dir = mkdtempSync(join(tmpdir(), "registry-e2e-inputs-"));
  try {
    const catalog = loadCatalogFile(writeCatalog(join(dir, "catalog.json"), registryRow()));
    const testing = catalog.rows.find((r) => r.label === "Testing");
    assert.deepEqual([testing.envelope, testing.egress[0].audience, testing.egress[0].installer.sha256], ["ExecuteLocal", "registry", PIP.sha256]);
    loadCatalogFile(writeCatalog(join(dir, "strict.json"), registryRow({ installer: { ...PIP, sha256: "0".repeat(64) }, amber: "refuse" })));

    const rules = AmdRulesAdmission.fromFiles({
      rulesPath: writeRules(join(dir, "rules.yaml")),
      axisPolicyPath: join(HALO, "axis-policy-readonly.yaml"),
      mode: "enforce",
    });
    const judged = async (command) => {
      const v = await rules.evaluate({ command });
      return [v.decision, v.engine.ruleIds];
    };
    assert.deepEqual(await judged("pip install 'gas-e2e-refused'"), ["refuse", ["AMD-E2E-REFUSED-PACKAGE"]]);
    assert.deepEqual(await judged("pip install 'gas-e2e-held'"), ["require_approval", ["AMD-E2E-HELD-PACKAGE"]]);
    const hops = [
      "pip install 'requests'",
      FACTS_COMMAND,
      installCommand({ drop: "inbox/registry/r1", installer: "pip-26.3-py3-none-any.whl", environment: ".venv" }),
      IMPORT_REQUESTS,
      NETWORK_TRY,
    ];
    for (const command of hops) assert.deepEqual(await judged(command), ["admit", []], command);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
