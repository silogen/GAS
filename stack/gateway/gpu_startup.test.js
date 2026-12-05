// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { defaultCatalogPath } from "../shared/catalog.js";
import { createUnifiedGateway } from "./unified_server.js";

test("direct gateway starts refuse a GPU catalog when calls use the session sandbox", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "gpu-sbx-start-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const catalog = JSON.parse(await readFile(defaultCatalogPath(), "utf8"));
  catalog.rows.find((row) => row.label === "Testing").axis = ["gpu", "rocm"];
  const catalogPath = join(dir, "catalog.json");
  await writeFile(catalogPath, JSON.stringify(catalog));
  const env = {
    GAS_LAYOUT: "user",
    GAS_PROFILE: "dev",
    GAS_POLICY_ENGINES: "none",
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_CATALOG: catalogPath,
    AXIS_POLICY_DIR: fileURLToPath(new URL("../platforms/halo/", import.meta.url)),
    SANDBOX_SOCKET: join(dir, "helper.sock"),
    HARNESS_IN_VM: "0",
  };
  const diagnostic = /catalog Testing: gpu requires host AXIS; calls use the session sandbox/;
  await t.test("unified gateway", async () => {
    let gateway;
    try {
      assert.throws(() => { gateway = createUnifiedGateway({ env: { ...env } }); }, diagnostic);
    } finally {
      await gateway?.close();
    }
  });
  await t.test("stdio connector", () => {
    const script = fileURLToPath(new URL("./tool_plane/server.js", import.meta.url));
    const result = spawnSync(process.execPath, [script], { env, input: "", encoding: "utf8", timeout: 10000 });
    assert.ifError(result.error);
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, diagnostic);
  });
});
