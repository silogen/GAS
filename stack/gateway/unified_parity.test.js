// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Parity: the unified gateway is a complete superset of the stdio connector's
// tool plane. These cover:
//   1. D0 gating/chokepoint attestation stamped on axis.session_start;
//   2. no session-level catalog admission: catalog children are each turn's;
//   3. OTEL trace_id on axis.toolcall (cross-plane correlation with llm.request).

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createInferenceProxy } from "./inference_plane/server.js";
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
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_ENGINES: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "d0-test", AXIS_USER: "test",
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
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_ENGINES: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "d0-fail", AXIS_USER: "test",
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

test("a gateway that sets a retired fixed-task setting does not start", async () => {
  await withDir(async (dir) => {
    for (const [key, value] of [["LEMON_CLASSIFY", "off"], ["AXIS_TASK", "Investigate a regression and run the tests"], ["AXIS_SELECTOR", "laya"], ["AXIS_SUBAGENT_TASK", "run the tests"], ["LAYA", "1"]]) {
      const env = {
        AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_ENGINES: "none", AXIS_STATE_ROOT: join(dir, "state"),
        AXIS_SESSION: "removed", AXIS_USER: "test", [key]: value,
      };
      assert.throws(() => createUnifiedGateway({ env, exec: okExec }), new RegExp(`refused to start: ${key} was removed`));
      assert.throws(() => createInferenceProxy({ env }), new RegExp(`refused to start: ${key} was removed`));
    }
  });
});

test("a gateway that sets LEMON_CLASSIFY_MODE does not start, and names GAS_SELECTOR", async () => {
  await withDir(async (dir) => {
    const env = {
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_ENGINES: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "renamed", AXIS_USER: "test", LEMON_CLASSIFY_MODE: "keyword",
    };
    assert.throws(() => createUnifiedGateway({ env, exec: okExec }), /refused to start: LEMON_CLASSIFY_MODE was renamed GAS_SELECTOR: set GAS_SELECTOR=keyword instead/);
  });
});

test("tool calls carry an OTEL trace_id (correlates with llm.request)", async () => {
  await withDir(async (dir) => {
    const env = {
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_ENGINES: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "trace-test", AXIS_USER: "test",
    };
    const gw = createUnifiedGateway({ env, exec: okExec });
    const out = await gw.runTool("echo x");
    gw.close();
    assert.match(out.event.trace_id || "", /^[0-9a-f]{32}$/, "toolcall has a 32-hex trace_id");
    assert.match(out.event.span_id || "", /^[0-9a-f]{16}$/, "toolcall has a 16-hex span_id");
  });
});

test("a session is not admitted at its start: its catalog leases are each turn's", async () => {
  await withDir(async (dir) => {
    const env = {
      AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_ENGINES: "none", AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "no-task", AXIS_USER: "test",
    };
    const gw = createUnifiedGateway({ env, exec: okExec });
    await gw.runTool("echo x");
    gw.close();
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const admit = db.prepare("SELECT COUNT(*) n FROM events WHERE event='axis.catalog.admit'").get().n;
    db.close();
    assert.equal(admit, 0, "no catalog admit event before a turn");
    assert.equal(gw.identity.catalogAdmit?.skipped, true);
    assert.equal(gw.identity.catalogAdmit?.reason, "classify_owns_admit");
  });
});
