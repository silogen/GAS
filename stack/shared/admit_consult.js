// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// DefenseClaw consult on the per-turn admit. Before the catalog admit, the
// user's prompt is inspected as a message; the verdict becomes a consult class
// that decideBroker acts on:
//
//   block, or severity HIGH/CRITICAL  -> veto: nothing minted, turn ReadOnly
//   confirm                           -> every label wider than ReadOnly held
//   allow / alert                     -> no effect
//   no answer                         -> "unreachable" (veto) when fail-closed,
//                                        "unavailable" (no effect) when open
//
// Production is always fail-closed. The prompt text goes to the DefenseClaw
// gateway (production requires it on loopback); the ledger keeps only the
// class, severity, rule ids and latency (and, when DefenseClaw did not answer,
// why), never the prompt.
//
// With DEFENSECLAW_SESSION=on the turn's prompt is a UserPromptSubmit on the
// hook route, so DefenseClaw opens a turn and has the user's request for the
// calls that follow, and every consult names the session in a header. The
// content checks (tool results, outside tool definitions and arguments) stay
// on the inspect route as messages: they are not the user's prompt.

import { readFileSync } from "node:fs";

import { DefenseClawAdmission } from "./admission/defenseclaw.js";
import { isProduction } from "./gas_profile.js";

export const CONSULT_MODES = Object.freeze(["off", "enforce"]);
export const SESSION_MODES = Object.freeze(["off", "on"]);

/** DEFENSECLAW_SESSION (off|on, off when unset here; the unified gateway sets
 *  it with applySessionDefault): whether GAS tells DefenseClaw how the session
 *  unfolds (shared/admission/session.js) or, as before, asks about each command
 *  and text on its own. */
export function sessionEnabled(env = {}) {
  const mode = String(env.DEFENSECLAW_SESSION || "off").trim() || "off";
  if (!SESSION_MODES.includes(mode)) throw new Error(`DEFENSECLAW_SESSION must be off|on, got ${mode}`);
  return mode === "on";
}

/** The unified gateway's default: DEFENSECLAW_SESSION=on when it is unset and
 *  DefenseClaw is consulted (DEFENSECLAW_CONSULT=enforce). The session's events
 *  come from both planes, so the standalone planes keep it off. Mutates `env`;
 *  true when it set the flag. */
export function applySessionDefault(env) {
  if (!env || String(env.DEFENSECLAW_SESSION || "").trim()) return false;
  if (consultConfig(env).mode !== "enforce") return false;
  env.DEFENSECLAW_SESSION = "on";
  return true;
}

export function consultConfig(env = {}) {
  const mode = String(env.DEFENSECLAW_CONSULT || "off").trim() || "off";
  const timeoutMs = Number(env.DEFENSECLAW_TIMEOUT_MS || 2000);
  return {
    mode,
    url: String(env.DEFENSECLAW_URL || "http://127.0.0.1:18970").replace(/\/+$/, ""),
    tokenFile: String(env.DEFENSECLAW_TOKEN_FILE || "").trim(),
    connector: String(env.DEFENSECLAW_CONNECTOR || "").trim() || null,
    version: String(env.DEFENSECLAW_VERSION || "").trim() || null,
    timeoutMs: Number.isInteger(timeoutMs) && timeoutMs > 0 ? timeoutMs : 2000,
    failClosed: isProduction(env) || String(env.DEFENSECLAW_CONSULT_FAIL || "").trim() === "closed",
  };
}

function readToken(path) {
  if (!path) return "";
  try {
    return readFileSync(path, "utf8").trim();
  } catch {
    return "";
  }
}

/** Verdict (admission contract) -> consult class. */
export function consultClass(verdict, { failClosed }) {
  if (!verdict?.reachable) return failClosed ? "unreachable" : "unavailable";
  const severity = verdict.engine?.severity;
  if (verdict.decision === "refuse") return "malicious";
  if (severity === "HIGH" || severity === "CRITICAL") return severity;
  if (verdict.decision === "require_approval") return "confirm";
  return "clean";
}

/** Verdict (admission contract) -> the consult record this module returns. */
export function consultFromVerdict(verdict, { failClosed }) {
  return {
    live: true,
    replay: false,
    producer: "defenseclaw",
    class: consultClass(verdict, { failClosed }),
    verdict: verdict.decision,
    reachable: verdict.reachable,
    severity: verdict.engine?.severity ?? "NONE",
    rule_ids: [...(verdict.engine?.ruleIds || [])],
    latency_ms: Math.round((verdict.engine?.latencyMs ?? 0) * 1000) / 1000,
    policy_digest: verdict.policyDigest ?? null,
    ...(verdict.reachable ? {} : { reason: verdict.reason }),
  };
}

/**
 * @param {{ engine?: object|null, role?: "content"|"prompt" }} [opts]
 *   role "prompt" is the turn's own prompt (inference_plane/turn_classify.js):
 *   with DEFENSECLAW_SESSION=on it is sent as UserPromptSubmit.
 * @returns {null | (args: { text: string, identity?: object, trace?: object|null,
 *                          lineage?: { campaign_id?: string, parent_session?: string|null }|null }) => Promise<object>}
 *   null when DEFENSECLAW_CONSULT=off. trace is the turn's, named to
 *   DefenseClaw as a traceparent; lineage.campaign_id the work's root lease,
 *   lineage.parent_session the session that started a subagent's session.
 */
export function createPromptConsult(env = {}, { engine = null, role = "content" } = {}) {
  const cfg = consultConfig(env);
  if (cfg.mode === "off") return null;
  if (!CONSULT_MODES.includes(cfg.mode)) throw new Error(`DEFENSECLAW_CONSULT must be off|enforce, got ${cfg.mode}`);
  const stateful = sessionEnabled(env);
  const sessionId = stateful ? String(env.AXIS_SESSION || "").trim() || null : null;
  const dc =
    engine ||
    new DefenseClawAdmission({
      url: cfg.url,
      token: readToken(cfg.tokenFile),
      mode: "enforce",
      version: cfg.version,
      timeoutMs: cfg.timeoutMs,
      connector: cfg.connector,
      clientName: "deskside-admit-consult",
      sessionId,
    });
  const toConsult = (verdict) => consultFromVerdict(verdict, cfg);
  if (stateful && role === "prompt") {
    return async ({ text, identity = null, trace = null, lineage = null }) =>
      toConsult(
        await dc.hook("UserPromptSubmit", {
          prompt: text,
          session: identity?.session || sessionId,
          root: lineage?.campaign_id ?? null,
          parent: lineage?.parent_session ?? null,
          trace,
        }),
      );
  }
  return async ({ text, identity = null, trace = null }) => toConsult(await dc.evaluatePrompt({ text, identity, trace }));
}

/** What the ledger keeps about a consult: which policy judged, and why, when
 *  DefenseClaw did not answer. */
export function consultSummary(consult) {
  if (!consult) return null;
  const { producer, class: cls, verdict, reachable, severity, rule_ids, latency_ms, reason, policy_digest } = consult;
  return {
    producer,
    class: cls,
    verdict,
    reachable,
    severity,
    rule_ids,
    latency_ms,
    policy_digest: policy_digest ?? null,
    ...(reachable === false && reason ? { reason } : {}),
  };
}
