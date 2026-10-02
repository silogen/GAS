#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's optional Claude Code PreToolUse hook. It only logs.
//
// claude_job.sh installs it, async and for mcp__axis__run only, when started
// with CLAUDE_HOOK=log. For each call it records what the harness was about to
// send to the connector, with DefenseClaw's opinion of the command, in the hook
// index: a separate stream beside the canonical record, joined to it on
// tool_use_id.
// It is never the record and never decides anything:
//
//   - It always exits 0 and prints nothing. A decision on stdout could only
//     loosen Claude Code's own permission flow ("allow" bypasses it).
//   - It is async, so Claude Code neither waits for it nor reads a decision.
//   - It writes the local spool before sending, because claude -p kills async
//     hooks still running when the session ends; drain.mjs ships what is left.
//     The first version is spooled before DefenseClaw is asked, so a hook
//     stopped while DefenseClaw is slow still leaves a record of the call.
//
// Configuration comes from the environment (config.js loadHookConfig);
// claude_job.sh has already validated it, so a problem found here is dropped
// rather than reported through the tool call.

import { TraceReader } from "../gateway/tool_plane/trace.js";
import { redactCommand } from "../gateway/tool_plane/axis.js";
import { loadHookConfig } from "./config.js";
import { readTokenFile } from "../shared/secret_file.js";
import { DefenseClawAdmission, ENGINE_NAME } from "../shared/admission/defenseclaw.js";
import { buildAdmissionCall, engineBlock, unreachableVerdict } from "../shared/admission/contract.js";
import { buildHookEvent, CUT_SHORT, hookIdentity, payloadCommand } from "./hook_event.js";
import { HookSpool } from "./spool.js";
import { shipToHookIndex } from "./hook_sink.js";

const RUN_TOOL = "mcp__axis__run";
const MAX_PAYLOAD_BYTES = 4 * 1024 * 1024;
// Past this the hook gives up and exits; whatever it spooled is drained later.
const DEADLINE_MS = 20_000;

function readStdin() {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    process.stdin.on("data", (c) => {
      size += c.length;
      if (size <= MAX_PAYLOAD_BYTES) chunks.push(c);
    });
    process.stdin.on("end", () => resolve(size <= MAX_PAYLOAD_BYTES ? Buffer.concat(chunks).toString("utf8") : ""));
    process.stdin.on("error", () => resolve(""));
  });
}

/** DefenseClaw is asked only about the run tool's commands, and only if configured. */
function asksDefenseClaw(cfg, payload) {
  return Boolean(cfg.defenseclaw.url) && payload?.tool_name === RUN_TOOL && payloadCommand(payload) !== null;
}

async function verdictFor(cfg, payload, identity, trace) {
  const dc = cfg.defenseclaw;
  const command = payloadCommand(payload);
  let token = "";
  try {
    token = readTokenFile(dc.tokenFile);
  } catch {
    /* evaluate() reports a missing token as an unreachable verdict */
  }
  const engine = new DefenseClawAdmission({
    url: dc.url,
    token,
    mode: "observe",
    version: dc.version,
    timeoutMs: dc.timeoutMs,
    clientName: "deskside-claude-code-hook",
  });
  return engine.evaluate(
    buildAdmissionCall({
      command,
      argvRedacted: ["bash", "-c", redactCommand(command)],
      cwd: typeof payload?.cwd === "string" ? payload.cwd : null,
      identity,
      trace,
    }),
  );
}

async function main() {
  const cfg = loadHookConfig(process.env);
  if (cfg.mode !== "log") return;

  const raw = await readStdin();
  let payload = null;
  try {
    payload = JSON.parse(raw);
  } catch {
    /* recorded with empty harness fields: a hook record that cannot be joined */
  }
  const identity = hookIdentity(process.env);
  const trace = new TraceReader(identity.session, process.env).current();
  const asking = asksDefenseClaw(cfg, payload);
  const spool = new HookSpool(cfg.spoolPath);
  let event = buildHookEvent({
    payload,
    identity,
    trace,
    clientVersion: cfg.clientVersion,
    verdict: asking
      ? unreachableVerdict({ name: ENGINE_NAME, version: cfg.defenseclaw.version, mode: "observe", reason: CUT_SHORT })
      : null,
  });
  spool.append(event);
  if (asking) {
    event = { ...event, engine: engineBlock(await verdictFor(cfg, payload, identity, trace), { mode: "observe" }) };
    spool.append(event);
  }
  if (!cfg.splunk.hecUrl) return;
  const { sent } = await shipToHookIndex([event], cfg.splunk, {
    sinkOptions: { maxRetries: 1, requestTimeoutMs: 3000, ackTimeoutMs: 5000 },
  });
  if (sent.length) spool.markSent([event]);
}

setTimeout(() => process.exit(0), DEADLINE_MS).unref();
main()
  .catch((e) => process.stderr.write(`[claude-code-hook] ${e?.message ?? e}\n`))
  .finally(() => process.exit(0));
