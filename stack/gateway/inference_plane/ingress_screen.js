// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The proxy's ingress screen (shared/ingress.js). Each tool result in a request
// is screened once, before the request is routed, so a withheld result reaches
// neither Lemonade nor the frontier tier. The harness re-sends its whole
// history on every request, so a withheld result is replaced every time it
// comes back. One llm.ingress row per result: tool, source class, digest,
// consult class and rule ids (command and path rules apart, as
// ignored_rule_ids: shared/ingress.js contentConsult), never the text. A
// result that taints is handed to
// `onIngress` before the request goes upstream, so the session is narrowed
// before the model can act on it.

import { consultSummary, createPromptConsult } from "../../shared/admit_consult.js";
import {
  WITHHOLD_CLASSES,
  contentConsult,
  scanChunks,
  smuggledText,
  sourceClass,
  taintReasons,
  toolResults,
  withheldNotice,
  withholdResults,
} from "../../shared/ingress.js";
import { visiblePrompt } from "../../shared/visible_prompt.js";

const CLASS_RANK = ["clean", "unavailable", "confirm", "unreachable", "HIGH", "CRITICAL", "malicious"];

/** One result's chunk verdicts as one: the worst class, every rule id. */
function combine(verdicts) {
  const worst = verdicts.reduce((a, b) => (CLASS_RANK.indexOf(b.class) > CLASS_RANK.indexOf(a.class) ? b : a));
  return {
    ...worst,
    rule_ids: [...new Set(verdicts.flatMap((v) => v.rule_ids || []))],
    latency_ms: Math.round(verdicts.reduce((s, v) => s + (v.latency_ms || 0), 0) * 1000) / 1000,
  };
}

const NO_ANSWER = Object.freeze({
  producer: "defenseclaw",
  class: "unreachable",
  verdict: null,
  reachable: false,
  severity: "NONE",
  rule_ids: [],
  latency_ms: 0,
});

// DefenseClaw's answer when a rule scan passes its 200 ms cap (see PIECE_CHARS
// in shared/ingress.js). Such a piece is asked again once, in pieces of
// SMALL_PIECE_CHARS; one of those that still times out counts as no answer.
const SCAN_TIMEOUT = /\bHTTP 504\b/;
const SMALL_PIECE_CHARS = 4096;
// Consults in flight per gateway, so a burst of large results does not slow
// every scan past the cap.
const MAX_IN_FLIGHT = 8;

function limiter(max) {
  let active = 0;
  const waiting = [];
  return async (fn) => {
    if (active < max) active += 1;
    else await new Promise((resolve) => waiting.push(resolve));
    try {
      return await fn();
    } finally {
      const next = waiting.shift();
      if (next) next();
      else active -= 1;
    }
  };
}

/**
 * @param {{ cfg: { workspaceTools: Set<string>, scanChars: number }, env?: object,
 *           consult?: Function|null, emit: (ingress: object, ctx: object) => void,
 *           onIngress?: ((session: string, turn: number, ingress: object) => void|Promise<void>)|null }} args
 *   consult defaults to the per-turn DefenseClaw consult; null (or
 *   DEFENSECLAW_CONSULT=off) classes results by source only.
 */
export function createIngressScreen({ cfg, env = {}, consult = undefined, emit, onIngress = null }) {
  const ask = consult === undefined ? createPromptConsult(env) : consult;
  const slot = limiter(MAX_IN_FLIGHT);
  const seen = new Map();

  async function consultPiece(text, identity, again = true) {
    const v = await slot(() => ask({ text, identity }));
    if (!again || text.length <= SMALL_PIECE_CHARS || v.reachable !== false || !SCAN_TIMEOUT.test(v.reason ?? "")) return [v];
    const { chunks } = scanChunks(text, { size: SMALL_PIECE_CHARS, limit: text.length });
    return (await Promise.all(chunks.map((c) => consultPiece(c, identity, false)))).flat();
  }

  async function judge(r, identity) {
    const smuggled = smuggledText(r.text);
    const ingress = {
      tool_use_id: r.tool_use_id,
      tool: r.tool,
      source_class: sourceClass(r.tool, cfg.workspaceTools),
      digest: r.digest,
      chars: r.text.length,
      hidden_chars: visiblePrompt(r.text).hidden,
      smuggled_chars: smuggled.length,
      scanned_chars: 0,
      truncated: false,
      consult: null,
      withheld: false,
      taint: [],
    };
    if (ask && r.text) {
      // Tag characters are appended as the ASCII they spell, so the rules read it.
      const text = smuggled ? `${r.text}\n${smuggled}` : r.text;
      const { chunks, truncated } = scanChunks(text, { limit: cfg.scanChars });
      ingress.scanned_chars = Math.min(text.length, cfg.scanChars);
      ingress.truncated = truncated;
      try {
        const verdicts = (await Promise.all(chunks.map((c) => consultPiece(c, identity)))).flat();
        ingress.consult = contentConsult(consultSummary(combine(verdicts)));
      } catch (e) {
        ingress.consult = { ...NO_ANSWER, reason: `the consult failed: ${e?.message || e}` };
      }
    }
    ingress.withheld = WITHHOLD_CLASSES.has(ingress.consult?.class);
    ingress.taint = taintReasons({
      source_class: ingress.source_class,
      consultClass: ingress.consult?.class ?? null,
      truncated: ingress.truncated,
    });
    return ingress;
  }

  /**
   * Screen `body` in place. Returns { changed, screened }: changed when a
   * withheld result was replaced, screened the results seen for the first time.
   * Throws when a tainting result could not be handed to onIngress; the caller
   * must not forward the request then.
   */
  async function screen(body, { identity, trace = null, lineage = null } = {}) {
    const results = toolResults(body);
    if (results.length === 0) return { changed: false, screened: [] };
    const keyOf = (r) => `${r.tool_use_id ?? ""}|${r.digest}`;
    const fresh = [];
    for (const r of results) {
      const key = keyOf(r);
      if (seen.has(key)) continue;
      const pending = judge(r, identity)
        .then(async (ingress) => {
          emit(ingress, { identity, trace, lineage });
          if (ingress.taint.length && typeof onIngress === "function") {
            await onIngress(identity.session, trace?.turn ?? 0, ingress);
          }
          return ingress;
        })
        .catch((e) => {
          seen.delete(key);
          throw e;
        });
      seen.set(key, pending);
      fresh.push(pending);
    }
    const screened = await Promise.all(fresh);
    const verdicts = new Map();
    for (const r of results) verdicts.set(r, await seen.get(keyOf(r)));
    const replaced = withholdResults(body, results, (r) => {
      const v = verdicts.get(r);
      return v?.withheld ? withheldNotice({ digest: v.digest, rule_ids: v.consult?.rule_ids ?? [] }) : null;
    });
    return { changed: replaced > 0, screened };
  }

  return { screen };
}
