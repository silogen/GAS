// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A GAS session as DefenseClaw sees it, with DEFENSECLAW_SESSION=on.
//
// Off, GAS asks DefenseClaw about each command and each text on its own. On
// (the unified gateway's default when DefenseClaw is consulted), it also tells
// DefenseClaw how the session unfolds, under the GAS session id on the Claude
// Code hook route: SessionStart, each turn's end (Stop), how each run call
// ended, and SessionEnd. The turn's prompt is its UserPromptSubmit
// (shared/admit_consult.js), which DefenseClaw 1.0.6 also gives its tool judge
// as the user's request. DefenseClaw 1.x holds a run's PreToolUse as a pending
// proposal until a PostToolUse for the same tool_use_id says the call ran, and
// only such calls count as the first step of its tool-call chains.
//
// A run is reported only when DefenseClaw judged it (GAS_POLICY_ENGINES names
// defenseclaw, as its default does): otherwise there is no proposal to resolve. By how it ended:
//   ran, exit 0                                  PostToolUse
//   ran, non-zero exit, timeout, sandbox refusal PostToolUseFailure
//   refused by GAS after DefenseClaw allowed it  PermissionDenied
//   refused by DefenseClaw                       nothing: it holds no proposal
// DefenseClaw takes the outcome from the event's name.
//
// Each event names the work's root lease, a subagent's session also the
// session that started it, and the trace of the turn it belongs to;
// SessionStart and SessionEnd the session's trace (defenseclaw.js). A turn's
// Stop is sent once the next prompt has opened a new trace, so the open turn's
// trace is kept for it.
//
// It uses the consult's DefenseClaw gateway and token (DEFENSECLAW_CONSULT=
// enforce). Every event returns DefenseClaw's verdict and never throws.

import { readFileSync } from "node:fs";

import { DefenseClawAdmission } from "./defenseclaw.js";
import { consultConfig, sessionEnabled } from "../admit_consult.js";

const DEFAULT_SCAN_CHARS = 262144;
// DefenseClaw's API reads at most 1 MiB of request body.
const MAX_RESPONSE_BYTES = 900_000;

function readToken(path) {
  if (!path) return "";
  try {
    return readFileSync(path, "utf8").trim();
  } catch {
    return "";
  }
}

const positiveInt = (value, fallback) => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
};

/** The event that reports a run, from its axis.toolcall record. */
export function reportEvent(event) {
  if (!event || event.decision === "block" || event.outcome === "not_run") return "PermissionDenied";
  return event.outcome === "ok" ? "PostToolUse" : "PostToolUseFailure";
}

/** What a run returned, as Claude Code's Bash tool reports it: stdout first,
 *  then stderr, within the ingress screen's scan limit and DefenseClaw's body
 *  limit. `truncated` when any of it was left out. */
export function toolResponse(result, scanChars = DEFAULT_SCAN_CHARS) {
  const stdoutAll = String(result?.stdout ?? "");
  const stderrAll = String(result?.stderr ?? "");
  let budget = scanChars;
  let truncated = stdoutAll.length + stderrAll.length > scanChars;
  for (;;) {
    const stdout = stdoutAll.slice(0, budget);
    const stderr = stderrAll.slice(0, Math.max(0, budget - stdout.length));
    const response = { stdout, stderr, interrupted: Boolean(result?.timedOut) };
    if (Buffer.byteLength(JSON.stringify(response)) <= MAX_RESPONSE_BYTES || budget <= 1024) {
      return { response, truncated, scanned: stdout.length + stderr.length };
    }
    budget = Math.floor(budget / 2);
    truncated = true;
  }
}

function failureReason(event, result) {
  if (event?.decision === "block") return `refused by GAS: ${event.block_reason ?? "policy"}`;
  if (event?.outcome === "timeout") return "timed out";
  if (event?.outcome === "sandbox_error") return `refused by the sandbox (${event.sandbox_hint ?? "unknown"})`;
  return `exit ${result?.code ?? "non-zero"}`;
}

/** True when DefenseClaw itself refused the call before it ran. */
function refusedByDefenseClaw(prerun) {
  return prerun?.name === "defenseclaw" && prerun.reachable === true && prerun.verdict === "refuse";
}

/**
 * @param {object} env
 * @param {{ sessionId: string, pairing?: boolean, engine?: object|null, rootOf?: () => string|null,
 *           parentOf?: () => string|null, sessionTraceOf?: () => object|null }} opts
 *   sessionId is the gateway's session (identity.session); pairing is whether
 *   DefenseClaw judges each run (GAS_POLICY_ENGINES names it). rootOf is
 *   the work's root lease once the broker has bound one, parentOf the session
 *   that started a subagent's session (null on a top-level session),
 *   sessionTraceOf the session's trace.
 * @returns {null | { sessionId, pairing, start, turn, ran, end, close }}
 *   null when DEFENSECLAW_SESSION=off.
 * @throws {Error} on a setting that cannot be used, so the gateway does not start.
 */
export function createDefenseClawSession(
  env = process.env,
  { sessionId, pairing = false, engine = null, rootOf = () => null, parentOf = () => null, sessionTraceOf = () => null } = {},
) {
  if (!sessionEnabled(env)) return null;
  const cfg = consultConfig(env);
  if (cfg.mode !== "enforce") {
    throw new Error("DEFENSECLAW_SESSION=on needs DEFENSECLAW_CONSULT=enforce: it uses the consult's DefenseClaw gateway and token");
  }
  if (!sessionId) throw new Error("DEFENSECLAW_SESSION=on needs the gateway's session id");
  const token = engine ? "" : readToken(cfg.tokenFile);
  if (!engine && !token) throw new Error(`DEFENSECLAW_SESSION=on needs DEFENSECLAW_TOKEN_FILE, the gateway token's file (got ${cfg.tokenFile || "none"})`);
  const dc =
    engine ||
    new DefenseClawAdmission({
      url: cfg.url,
      token,
      mode: "enforce",
      version: cfg.version,
      timeoutMs: cfg.timeoutMs,
      connector: cfg.connector,
      clientName: "deskside-session",
      sessionId,
    });
  const scanChars = positiveInt(env.GAS_INGRESS_SCAN_CHARS, DEFAULT_SCAN_CHARS);
  let starting = null;
  let ended = false;
  let openTurn = null;
  const withIds = (fields = {}) => ({ session: sessionId, root: rootOf(), parent: parentOf(), ...fields });

  /** SessionStart, once. One DefenseClaw did not answer is not sent again:
   *  it also opens the session's turn and agent ids on UserPromptSubmit, and
   *  a retry on every call would add its timeout to each while it is down. */
  function start() {
    if (ended) return Promise.resolve(null);
    starting ??= dc.hook("SessionStart", withIds({ trace: sessionTraceOf() }));
    return starting;
  }

  /** A new user turn begins under `trace`: the open turn's Stop, under that
   *  turn's trace. DefenseClaw then drops that turn's proposals that never got
   *  a result. */
  async function turn(trace = null) {
    if (ended) return null;
    const open = openTurn;
    openTurn = { trace };
    return open ? dc.hook("Stop", withIds({ trace: open.trace })) : null;
  }

  /**
   * How a run call ended. Returns { event, verdict, truncated, scanned } with
   * DefenseClaw's verdict on the call's result, or null when nothing was
   * reported.
   * @param {{ command: string, tool?: string|null, input?: object|null, toolUseId: string, cwd?: string|null,
   *           ran: boolean, event: object, result?: object|null, prerun?: object|null, trace?: object|null }} run
   *   tool and input name a file tool call as its check did (the Claude Code
   *   tool and its arguments), null for a run; event is the axis.toolcall
   *   record; prerun its admission.engine block; trace its turn's.
   */
  async function ran({ command, tool = null, input = null, toolUseId, cwd = null, ran: didRun, event, result = null, prerun = null, trace = null }) {
    if (!pairing || ended || !toolUseId) return null;
    if (!didRun && refusedByDefenseClaw(prerun)) return null;
    await start();
    const name = didRun ? reportEvent(event) : "PermissionDenied";
    const r = didRun ? toolResponse(result, scanChars) : { response: undefined, truncated: false, scanned: 0 };
    const verdict = await dc.hook(
      name,
      withIds({
        trace,
        toolUseId,
        command,
        tool,
        input,
        cwd,
        toolResponse: r.response,
        error: name === "PostToolUse" ? null : failureReason(event, result),
      }),
    );
    return { event: name, verdict, truncated: r.truncated, scanned: r.scanned };
  }

  /** The open turn's Stop, then SessionEnd, once. */
  async function end() {
    if (ended) return null;
    ended = true;
    if (openTurn) {
      const open = openTurn;
      openTurn = null;
      await dc.hook("Stop", withIds({ trace: open.trace }));
    }
    return dc.hook("SessionEnd", withIds({ trace: sessionTraceOf() }));
  }

  return { sessionId, pairing, start, turn, ran, end, close: () => dc.close() };
}

/** Rule ids of DefenseClaw's tool-call chains: a finding across calls. */
export function chainRuleIds(ruleIds) {
  return (ruleIds ?? []).filter((id) => typeof id === "string" && id.startsWith("chain."));
}
