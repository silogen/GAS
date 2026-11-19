// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway mints from the catalog it read at start. An edit to the file
// afterwards only ever narrows that (shared/authority_epoch.js): a row it
// removes is minted no more, the rest are minted as read, and a run ordinal
// keeps naming the role the run tool described.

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

test("unified: a row removed after start grants the next turn nothing of it", async () => {
  await withGateway(
    { AXIS_SESSION: "uni-cat-pin-turn", LEMON_CLASSIFY: "on", LEMON_CLASSIFY_MODE: "keyword" },
    async ({ gw, catalogPath }) => {
      await dropInvestigation(catalogPath);
      await gw.classifyRequest(newTurn("investigate the logs"));
      const roles = gw.identity.catalogAdmit?.authorities || [];
      const inv = roles.find((a) => a.label === "Investigation");
      assert.equal(inv?.role_id, 0, "ordinals are the copy read at start");
      assert.equal(inv.mint, false);
      assert.equal(inv.reason, "unknown_catalog_row");
      const turn = JSON.parse(gw.sink.leases().get(gw.identity.turnLeaseId).authority_epoch);
      assert.equal(turn.label, null, "the turn's lease holds no row the file no longer has");
      const call = await gw.runTool("ls", undefined, null, 0);
      assert.equal(call.ran, true);
      assert.equal(call.event.lease_id, gw.identity.turnLeaseId);
    },
  );
});

test("unified: a row removed after start is not minted at session admission, and the other ordinals stay", async () => {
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
        ["1:Testing:L103"],
      );
      const call = await gw.runTool("ls", undefined, null, 1);
      assert.equal(call.event.lease_id, "L103", "Testing keeps the ordinal the run tool described");
      const gone = await gw.runTool("ls", undefined, null, 0);
      assert.notEqual(gone.event?.lease_id, "L102");
    },
  );
});
