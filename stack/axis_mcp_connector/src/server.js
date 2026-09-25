#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Client-side MCP stdio server for Claude Code (AMD-only deployment).
//
// Two-plane model: Claude Code gets *inference* from a local Lemonade server,
// and routes every side-effecting *tool call* through this connector. The
// harness is launched with Bash/Read/Write/Edit disallowed so the only way for
// the agent to act on the machine is the `run` tool here — which gives complete
// audit coverage.
//
// Per `run` call the pipeline is:
//   1. identity   — session_start once; catalog admit if AXIS_TASK; seq.
//   2. broker     — commit STATE + authority chain + EVENTS intent; receipt.
//   3. axis       — only after receipt, in the lease workspace (M1).
//   4. sqlite     — axis.toolcall outcome (same command_id) -> EVENTS chain.
//   5. return the command output (or a [blocked] notice) to Claude Code.
// On shutdown (stdin close / SIGTERM) emit axis.session_end.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

import { SessionIdentity } from "./identity.js";
import { TraceReader } from "./trace.js";
import { runInSandbox } from "./axis.js";
import {
  SqliteEventSink,
  buildSessionStart,
  buildSessionEnd,
} from "./sqlite_events.js";
import { resolveChokepoint, gatingAttestedFromEnv } from "./chokepoint.js";
import { handleRun } from "./run_handler.js";
import { runCatalogAdmit } from "./catalog_session.js";
import { commitLineageStart } from "./broker.js";
import {
  JsonlFallbackSink,
  defaultFallbackPath,
} from "./fallback_sink.js";
import {
  stateRootFromAuditDb,
  tmpPath,
} from "../../shared/state_namespace.js";

const cfg = {
  axisBin: process.env.AXIS_BIN || "axis",
  axisPolicy: process.env.AXIS_POLICY || "/etc/axis/coding-agent.yaml",
  auditDb: process.env.AUDIT_DB || "./audit.db",
};
const stateRoot = stateRootFromAuditDb(cfg.auditDb);

const identity = new SessionIdentity(process.env);
// Reads the per-turn trace the inference proxy writes to the shared statefile so
// tool calls carry the same trace_id as the turn's LLM calls.
const traceReader = new TraceReader(identity.session, process.env);
const sink = new SqliteEventSink({ dbPath: cfg.auditDb });
const fallback = new JsonlFallbackSink({
  filePath: defaultFallbackPath(cfg.auditDb),
});

const log = (...a) => console.error("[axis-mcp]", ...a);

async function ensureSessionStarted() {
  if (identity.start()) {
    try {
      const gating_attested = gatingAttestedFromEnv();
      const chokepoint = resolveChokepoint();
      const extra = {};
      if (gating_attested !== undefined) extra.gating_attested = gating_attested;
      if (chokepoint !== undefined) extra.chokepoint = chokepoint;
      const started = commitLineageStart(sink, {
        identity,
        env: process.env,
      });
      if (started && !started.ok) {
        log("lineage start failed:", started.code);
        identity.catalogAdmit = {
          skipped: true,
          reason: started.code || "unknown_lease",
          authorities: [],
        };
      } else if (started?.ok && typeof identity.rememberWallet === "function") {
        identity.rememberWallet({ lease_id: identity.lineage.lease_id });
      }
      sink.emit(buildSessionStart(identity, extra));
      if (!identity.catalogAdmit) {
        identity.catalogAdmit = await runCatalogAdmit({
          sink,
          identity,
          env: process.env,
        });
      }
      if (identity.catalogAdmit?.error) {
        log("catalog admit failed:", identity.catalogAdmit.error);
      } else if (!identity.catalogAdmit?.skipped) {
        log(
          "catalog admit",
          identity.catalogAdmit?.jev_source || "unknown",
          (identity.catalogAdmit?.authorities || [])
            .map((a) => `${a.label}:${a.action}:${a.lease_id || "none"}`)
            .join(",") || "none",
        );
      }
    } catch (e) {
      log("session_start emit failed:", e.message || e);
    }
  }
}

const server = new McpServer({ name: "axis", version: "0.1.0" });

server.tool(
  "run",
  "Run a shell command on the local machine inside an AXIS sandbox " +
    "(Landlock + seccomp + netns). Returns the command's stdout/stderr and " +
    "exit code. Every call is recorded as an audit event in the local SQLite " +
    "database.",
  { command: z.string().describe("The shell command to execute.") },
  async ({ command }) => {
    await ensureSessionStarted();
    const seq = identity.nextSeq();
    const trace = traceReader.current();
    const leaseTmp = tmpPath(stateRoot, identity.lineage.lease_id);
    const out = await handleRun({
      command,
      identity,
      seq,
      trace,
      sink,
      fallback,
      env: process.env,
      stateRoot,
      exec: (cmd, ctx = {}) =>
        runInSandbox({
          axisBin: cfg.axisBin,
          policy: cfg.axisPolicy,
          command: cmd,
          cwd: ctx.cwd,
          env: leaseTmp
            ? { ...process.env, TMPDIR: leaseTmp, TMP: leaseTmp, TEMP: leaseTmp }
            : undefined,
        }),
    });
    log(
      `run seq=${seq} session=${identity.session} trace=${trace.trace_id}: ${command} -> ` +
        `decision=${out.event.decision} outcome=${out.event.outcome} ` +
        `admission=${out.event.admission.decision}`,
    );
    return { content: [{ type: "text", text: out.mcpText }] };
  },
);

server.tool(
  "session_info",
  "Report this agent session's identity, catalog admit (if AXIS_TASK), and " +
    "the number of tool calls recorded so far.",
  {},
  async () => {
    await ensureSessionStarted();
    const body = {
      ...identity.identityBlock(),
      policy: { id: identity.policyId, source: identity.policySource },
      tool_calls: identity.seq,
      audit_db: cfg.auditDb,
      catalog: identity.catalogAdmit,
    };
    return { content: [{ type: "text", text: JSON.stringify(body, null, 2) }] };
  },
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  log(
    `connected; session=${identity.session} axis=${cfg.axisBin} policy=${cfg.axisPolicy} ` +
      `audit_db=${cfg.auditDb}`,
  );

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (identity.end()) {
      try {
        sink.emit(buildSessionEnd(identity));
      } catch (e) {
        log("session_end emit failed:", e.message || e);
      }
    }
    sink.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  process.stdin.on("close", shutdown);
}

main().catch((e) => {
  log("fatal:", e);
  process.exit(1);
});
