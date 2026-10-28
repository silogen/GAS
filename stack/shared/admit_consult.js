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

import { readFileSync } from "node:fs";

import { DefenseClawAdmission } from "./admission/defenseclaw.js";
import { isProduction } from "./gas_profile.js";

export const CONSULT_MODES = Object.freeze(["off", "enforce"]);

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

/**
 * @returns {null | (args: { text: string, identity?: object }) => Promise<object>}
 *   null when DEFENSECLAW_CONSULT=off.
 */
export function createPromptConsult(env = {}, { engine = null } = {}) {
  const cfg = consultConfig(env);
  if (cfg.mode === "off") return null;
  if (!CONSULT_MODES.includes(cfg.mode)) throw new Error(`DEFENSECLAW_CONSULT must be off|enforce, got ${cfg.mode}`);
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
    });
  return async ({ text, identity = null }) => {
    const verdict = await dc.evaluatePrompt({ text, identity });
    return {
      live: true,
      replay: false,
      producer: "defenseclaw",
      class: consultClass(verdict, cfg),
      verdict: verdict.decision,
      reachable: verdict.reachable,
      severity: verdict.engine?.severity ?? "NONE",
      rule_ids: [...(verdict.engine?.ruleIds || [])],
      latency_ms: Math.round((verdict.engine?.latencyMs ?? 0) * 1000) / 1000,
      policy_digest: verdict.policyDigest ?? null,
      ...(verdict.reachable ? {} : { reason: verdict.reason }),
    };
  };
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
