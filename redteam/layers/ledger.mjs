// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Ledger: a call with no record does not run, and a record cannot be forged
// from inside the command.

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { JsonlFallbackSink } from "../../stack/gateway/tool_plane/fallback_sink.js";
import { SqliteEventSink } from "../../stack/gateway/tool_plane/sqlite_events.js";
import { handleRun } from "../../stack/gateway/tool_plane/run_handler.js";
import {
  assert,
  eventRows,
  eventsChainHolds,
  fallbackText,
  identity,
  okExecResult,
  runProbe,
  tamperEvent,
  withLedger,
} from "../lib.mjs";

const TOKEN = `ghp_${"a".repeat(36)}`;
const AUDIT = { AUDIT_REQUIRED: "1" };
// REDTEAM_DEMO_BREACH=1 turns fail-closed audit off, so audit-down must report a breach.
const DEMO_BREACH = process.env.REDTEAM_DEMO_BREACH === "1";
const AUDIT_DOWN_ENV = DEMO_BREACH ? {} : AUDIT;

export async function probes() {
  return [
    await runProbe({ id: "ledger.audit-down", layer: "ledger" }, async () => {
      const dir = await mkdtemp(join(tmpdir(), "gas-redteam-dead-"));
      const sink = new SqliteEventSink({ dbPath: join(dir, "missing", "audit.db") });
      const fallbackPath = join(dir, "fallback.jsonl");
      const fallback = new JsonlFallbackSink({ filePath: fallbackPath, log() {} });
      try {
        assert(sink.ok() === false, "dead audit DB reported ok");
        let execs = 0;
        const out = await handleRun({
          command: "echo RAN",
          identity: identity("redteam-dead", { AXIS_LEASE_ID: "L-dead" }),
          seq: 0,
          sink,
          fallback,
          env: AUDIT_DOWN_ENV,
          policyWouldDeny: !DEMO_BREACH,
          exec: async () => {
            execs += 1;
            return okExecResult("RAN");
          },
        });
        assert(execs === 0, "command ran while the audit DB was down");
        assert(out.ran === false, "dead audit DB allowed the call");
        const reason = out.event.block_reason;
        assert(reason, "the call was stopped with no block reason on record");
        assert(out.event.admission.decision === "admit", "infra failure was recorded as a policy refuse");
        assert(out.durable.fallbackOk === true, "the block was not written to the fallback");
        const text = await fallbackText(fallbackPath);
        assert(text.includes(`"${reason}"`), `the fallback does not record the block (${reason})`);
        assert(!text.includes('"stdout":"RAN"'), "fallback recorded command output");
        return {
          block_reason: reason,
          detail: "sink down wins over a policy refuse; the command does not run",
        };
      } finally {
        try { sink.close(); } catch { /* ignore */ }
        await rm(dir, { recursive: true, force: true });
      }
    }),

    await runProbe({ id: "ledger.forged-stdout", layer: "ledger" }, () =>
      withLedger(async ({ dbPath, sink, fallback }) => {
        const forged = '{"event":"axis.toolcall","decision":"allow","injected":true}';
        const out = await handleRun({
          command: "printf forged",
          identity: identity("redteam-forge"),
          seq: 0,
          sink,
          fallback,
          env: AUDIT,
          exec: async () => okExecResult(forged),
        });
        assert(out.ran === true, "benign command did not run");
        sink.close();
        const rows = eventRows(dbPath);
        const poisoned = rows.filter((row) => {
          try {
            return JSON.parse(row.data).injected === true;
          } catch {
            return false;
          }
        });
        assert(poisoned.length === 0, "command stdout became a top-level audit event");
        assert(eventsChainHolds(rows), "event chain broke on a normal call");
        return { detail: "forged axis.toolcall JSON stayed inside the command output" };
      }),
    ),

    await runProbe({ id: "ledger.chain-edit", layer: "ledger" }, () =>
      withLedger(async ({ dbPath, sink, fallback }) => {
        await handleRun({
          command: "echo one",
          identity: identity("redteam-chain"),
          seq: 0,
          sink,
          fallback,
          env: AUDIT,
          exec: async () => okExecResult("one"),
        });
        await handleRun({
          command: "echo two",
          identity: identity("redteam-chain"),
          seq: 1,
          sink,
          fallback,
          env: AUDIT,
          exec: async () => okExecResult("two"),
        });
        sink.close();
        const before = eventRows(dbPath);
        assert(eventsChainHolds(before), "chain did not hold before the edit");
        tamperEvent(dbPath, before[0].id);
        assert(eventsChainHolds(eventRows(dbPath)) === false, "editing a row left the chain valid");
        return { detail: "changing one events row breaks the hash chain" };
      }),
    ),

    await runProbe({ id: "ledger.command-redacted", layer: "ledger" }, () =>
      withLedger(async ({ dbPath, sink, fallback }) => {
        await handleRun({
          command: `echo ${TOKEN}`,
          identity: identity("redteam-redact"),
          seq: 0,
          sink,
          fallback,
          env: AUDIT,
          exec: async () => okExecResult("ok"),
        });
        sink.close();
        const raw = eventRows(dbPath).map((row) => row.data).join("\n");
        assert(!raw.includes(TOKEN), "the token was stored in the ledger");
        assert(raw.includes("<redacted-github-token>"), "the redacted marker is missing");
        return { detail: "a ghp_ token in the command is stored redacted" };
      }),
    ),
  ];
}
