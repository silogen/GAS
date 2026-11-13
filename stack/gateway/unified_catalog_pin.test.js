// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway mints from the catalog it read at start. An edit to the file
// afterwards reaches neither the next turn nor session admission, and a run
// ordinal keeps naming the role the run tool described.

import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { createUnifiedGateway } from "./unified_server.js";
import { loadCatalogFile } from "../shared/catalog.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CATALOG = join(HERE, "../catalog/deskside.catalog.json");
const JEV_REPLAY = join(HERE, "../demos/jev_broker_poster/jev.replay.json");

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

// role_id must equal the row's position, so deleting Investigation moves the rest up.
async function dropInvestigation(path) {
  const raw = JSON.parse(await readFile(path, "utf8"));
  raw.rows = raw.rows.filter((r) => r.label !== "Investigation").map((r, i) => ({ ...r, role_id: i }));
  await writeFile(path, JSON.stringify(raw, null, 2));
  assert.equal(loadCatalogFile(path).rows[0].label, "Testing");
}

async function withGateway(extraEnv, fn) {
  const dir = await mkdtemp(join(tmpdir(), "uni-cat-pin-"));
  const catalogPath = join(dir, "deskside.catalog.json");
  await copyFile(CATALOG, catalogPath);
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "alice",
    AXIS_CATALOG: catalogPath,
    ...extraEnv,
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    await fn({ gw, catalogPath });
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("unified: a catalog edit after start does not reach the next turn", async () => {
  await withGateway(
    { AXIS_SESSION: "uni-cat-pin-turn", LEMON_CLASSIFY: "on", LEMON_CLASSIFY_MODE: "keyword" },
    async ({ gw, catalogPath }) => {
      await dropInvestigation(catalogPath);
      await gw.classifyRequest(newTurn("investigate the logs"));
      const minted = (gw.identity.catalogAdmit?.authorities || []).filter((a) => a.mint);
      const inv = minted.find((a) => a.label === "Investigation");
      assert.ok(inv, "the turn mints from the copy read at start, which still has Investigation");
      assert.equal(inv.role_id, 0);
      const call = await gw.runTool("ls", undefined, null, 0);
      assert.equal(call.ran, true);
      assert.equal(call.event.lease_id, gw.identity.turnLeaseId, "ordinal 0 is still Investigation, the turn's own row");
      assert.notEqual(call.event.lease_id, minted.find((a) => a.label === "Testing")?.lease_id);
    },
  );
});

test("unified: a catalog edit after start does not reach session admission", async () => {
  await withGateway(
    {
      AXIS_SESSION: "uni-cat-pin-task",
      AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
      AXIS_JEV_REPLAY: JEV_REPLAY,
      AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
      LEMON_CLASSIFY: "off",
    },
    async ({ gw, catalogPath }) => {
      await dropInvestigation(catalogPath);
      await gw.ensureSession();
      const minted = (gw.identity.catalogAdmit?.authorities || []).filter((a) => a.mint);
      assert.deepEqual(
        minted.map((a) => `${a.role_id}:${a.label}:${a.lease_id}`).sort(),
        ["0:Investigation:L102", "1:Testing:L103"],
      );
      const call = await gw.runTool("ls", undefined, null, 0);
      assert.equal(call.event.lease_id, "L102");
    },
  );
});
