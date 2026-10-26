// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Unified gateway with ledger checkpoints on: the start checkpoint is
// witnessed before the gateway serves, tool calls land in a later checkpoint,
// and close writes a witnessed stop checkpoint.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { ensureLedgerId } from "../shared/ledger_checkpoint.js";
import { writeSoftwareKey } from "../shared/ledger_signer.js";
import { writeTombstone } from "../shared/ledger_tombstone.js";
import { WitnessStore } from "../witness/store.js";
import { enroll } from "../witness/core.js";
import { createWitness } from "../witness/witnessd.mjs";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

test("gateway checkpoints are witnessed at start and stop", async () => {
  const dir = mkdtempSync(join(tmpdir(), "unified-ledger-"));
  const store = new WitnessStore(join(dir, "witness"));
  store.initKey();
  const server = createServer(createWitness({ store }).handle);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const keyFile = join(dir, "desk.key");
    const { publicKeyPem } = writeSoftwareKey(keyFile);
    const auditDb = join(dir, "audit.db");
    const pre = new Database(auditDb);
    const ledgerId = ensureLedgerId(pre);
    pre.close();
    enroll(store, { ledgerId, publicKeyPem, desk: "test", by: "it-test" });

    const env = {
      AUDIT_DB: auditDb,
      GAS_POLICY_AUTHORITY: "none",
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "gw-ledger",
      AXIS_USER: "alice",
      LEMON_CLASSIFY: "off",
      LEDGER_SIGNER: "software",
      LEDGER_SIGNING_KEY_FILE: keyFile,
      LEDGER_WITNESS_URL: `http://127.0.0.1:${server.address().port}`,
      LEDGER_WITNESS_PUBKEY_FILE: join(dir, "witness", "witness-key.pub.pem"),
      LEDGER_CHECKPOINT_INTERVAL_MS: "0",
    };
    const gw = createUnifiedGateway({ env, exec: okExec });
    await gw.ledgerReady;
    const started = gw.checkpointer.health();
    assert.equal(started.ledger_id, ledgerId);
    assert.equal(started.witnessed_seq, started.last_seq);
    assert.equal(store.latest(ledgerId).body.reason, "start");
    const eventsAtStart = store.latest(ledgerId).body.logs.events.size;

    const run = await gw.runTool("echo hi");
    assert.equal(run.ran, true);
    await gw.close();

    const last = store.latest(ledgerId);
    assert.equal(last.body.reason, "stop");
    assert.ok(last.body.logs.events.size > eventsAtStart);
    assert.ok(last.body.logs.authority.size >= 1);
    assert.deepEqual(store.alarms({ ledgerId }), []);
    assert.match(readFileSync(join(dir, "witness", "ledgers", `${ledgerId}.jsonl`), "utf8"), /"reason":"stop"/);
  } finally {
    await new Promise((r) => server.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a lease row edited while the gateway runs blocks the next call as ledger_state_mismatch", async () => {
  const dir = mkdtempSync(join(tmpdir(), "unified-ledger-edit-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_AUTHORITY: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gw-ledger-edit",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "off",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    const honest = await gw.runTool("echo honest");
    assert.equal(honest.ran, true);

    const db = new Database(env.AUDIT_DB);
    db.prepare("UPDATE leases SET lease_epoch = lease_epoch + 1").run();
    db.close();

    const edited = await gw.runTool("echo after the edit");
    assert.equal(edited.ran, false);
    assert.equal(edited.event.block_reason, "ledger_state_mismatch");
    assert.match(edited.mcpText, /ledger integrity/);
    const reader = new Database(env.AUDIT_DB, { readonly: true });
    const reported = reader.prepare("SELECT data FROM events WHERE event = 'axis.ledger.state_mismatch'").all();
    reader.close();
    assert.ok(reported.some((r) => JSON.parse(r.data).field === "lease_epoch"));
  } finally {
    await gw.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a gateway refuses a ledger path that moved to another writer", () => {
  const dir = mkdtempSync(join(tmpdir(), "unified-ledger-moved-"));
  try {
    const auditDb = join(dir, "audit.db");
    writeTombstone(auditDb, { moved_to: "/var/lib/gas/audit.db", at: 1793000000, by: "promote_ledger" });
    const env = { AUDIT_DB: auditDb, GAS_POLICY_AUTHORITY: "none", AXIS_WORKSPACE: dir, AXIS_STATE_ROOT: join(dir, "state"), LEMON_CLASSIFY: "off" };
    assert.throws(() => createUnifiedGateway({ env, exec: okExec }), /moved to \/var\/lib\/gas\/audit\.db .* fenced/);
    assert.match(readFileSync(auditDb, "utf8"), /^GAS-LEDGER-MOVED/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the /mcp token comes from GATEWAY_MCP_TOKEN_FILE or the service's credential", async () => {
  const dir = mkdtempSync(join(tmpdir(), "unified-mcp-token-"));
  const base = { GAS_POLICY_AUTHORITY: "none", AXIS_WORKSPACE: dir, AXIS_STATE_ROOT: join(dir, "state"), LEMON_CLASSIFY: "off" };
  try {
    writeFileSync(join(dir, "token"), "from-file\n");
    const fromFile = createUnifiedGateway({ env: { ...base, AUDIT_DB: join(dir, "a.db"), GATEWAY_MCP_TOKEN_FILE: join(dir, "token") }, exec: okExec });
    assert.equal(fromFile.cfg.mcpToken, "from-file");
    assert.equal(fromFile.cfg.mcpTokenMinted, false);
    await fromFile.close();

    mkdirSync(join(dir, "creds"));
    writeFileSync(join(dir, "creds", "mcp-token"), "from-credential");
    const fromCredential = createUnifiedGateway({ env: { ...base, AUDIT_DB: join(dir, "b.db"), CREDENTIALS_DIRECTORY: join(dir, "creds") }, exec: okExec });
    assert.equal(fromCredential.cfg.mcpToken, "from-credential");
    await fromCredential.close();

    writeFileSync(join(dir, "empty"), "\n");
    assert.throws(() => createUnifiedGateway({ env: { ...base, AUDIT_DB: join(dir, "c.db"), GATEWAY_MCP_TOKEN_FILE: join(dir, "empty") }, exec: okExec }), /is empty/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
