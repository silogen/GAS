// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Parity: the unified gateway is a complete superset of the stdio connector's
// tool plane. These cover the three features that were connector-only until now:
//   1. D0 gating/chokepoint attestation stamped on axis.session_start;
//   2. catalog / JEV session admission (AXIS_TASK) minting catalog children;
//   3. OTEL trace_id on axis.toolcall (cross-plane correlation with llm.request).

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

async function withDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), "uni-parity-"));
  try { await fn(dir); } finally { await rm(dir, { recursive: true, force: true }); }
}

test("session_start carries D0 gating + chokepoint attestation", async () => {
  await withDir(async (dir) => {
    const env = {
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_AUTHORITY: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "d0-test", AXIS_USER: "test", LEMON_CLASSIFY: "off",
      ATTESTATION_CHOKEPOINT: "verified",
    };
    const gw = createUnifiedGateway({ env, exec: okExec });
    await gw.runTool("echo x"); // triggers ensureSession
    gw.close();
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const ev = JSON.parse(db.prepare("SELECT data FROM events WHERE event='axis.session_start'").get().data);
    db.close();
    assert.equal(ev.gating_attested, true, "gating_attested stamped");
    assert.equal(ev.attestation?.chokepoint, "verified", "chokepoint stamped");
  });
});

test("gating_attested=false is stamped when the door failed", async () => {
  await withDir(async (dir) => {
    const env = {
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_AUTHORITY: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "d0-fail", AXIS_USER: "test", LEMON_CLASSIFY: "off",
      GATING_ATTESTED: "0",
    };
    const gw = createUnifiedGateway({ env, exec: okExec });
    await gw.runTool("echo x");
    gw.close();
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const ev = JSON.parse(db.prepare("SELECT data FROM events WHERE event='axis.session_start'").get().data);
    db.close();
    assert.equal(ev.gating_attested, false);
  });
});

test("catalog/JEV admission mints catalog children when AXIS_TASK is set", async () => {
  await withDir(async (dir) => {
    const replay = join(dir, "jev.json");
    await writeFile(replay, JSON.stringify({
      threshold: 0.7,
      questions: {
        Investigation: { noul: 0.98 }, Testing: { noul: 0.91 },
        Remediation: { noul: 0.82 }, Research: { noul: 0.75 },
      },
    }));
    const env = {
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_AUTHORITY: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "cat-test", AXIS_USER: "test", LEMON_CLASSIFY: "off",
      AXIS_TASK: "Investigate a regression and run the tests",
      AXIS_JEV_REPLAY: replay,
    };
    const gw = createUnifiedGateway({ env, exec: okExec });
    await gw.runTool("echo x");
    gw.close();
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const admit = db.prepare("SELECT data FROM events WHERE event='axis.catalog.admit'").get();
    assert.ok(admit, "axis.catalog.admit event emitted");
    const ev = JSON.parse(admit.data);
    const byLabel = Object.fromEntries(ev.authorities.map((a) => [a.label, a]));
    assert.equal(byLabel.Investigation?.mint, true, "Investigation minted");
    assert.equal(byLabel.Testing?.mint, true, "Testing minted");
    assert.notEqual(byLabel.Remediation?.mint, true, "Remediation held (require_approval)");
    // the minted catalog children exist in the lease store
    const root = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").get().lease_id;
    const kids = db.prepare("SELECT COUNT(*) n FROM leases WHERE parent_lease_id = ?").get(root).n;
    db.close();
    assert.ok(kids >= 2, `catalog children minted under root (got ${kids})`);
  });
});

test("tool calls carry an OTEL trace_id (correlates with llm.request)", async () => {
  await withDir(async (dir) => {
    const env = {
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_AUTHORITY: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "trace-test", AXIS_USER: "test", LEMON_CLASSIFY: "off",
    };
    const gw = createUnifiedGateway({ env, exec: okExec });
    const out = await gw.runTool("echo x");
    gw.close();
    assert.match(out.event.trace_id || "", /^[0-9a-f]{32}$/, "toolcall has a 32-hex trace_id");
    assert.match(out.event.span_id || "", /^[0-9a-f]{16}$/, "toolcall has a 16-hex span_id");
  });
});

test("no AXIS_TASK -> catalog admit is skipped (backward compatible)", async () => {
  await withDir(async (dir) => {
    const env = {
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_AUTHORITY: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "no-task", AXIS_USER: "test", LEMON_CLASSIFY: "off",
    };
    const gw = createUnifiedGateway({ env, exec: okExec });
    await gw.runTool("echo x");
    gw.close();
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const admit = db.prepare("SELECT COUNT(*) n FROM events WHERE event='axis.catalog.admit'").get().n;
    db.close();
    assert.equal(admit, 0, "no catalog admit event without AXIS_TASK");
    assert.equal(gw.identity.catalogAdmit?.skipped, true);
  });
});
