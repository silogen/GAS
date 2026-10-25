// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The proxy's ingress screen (shared/ingress.js). Each tool result in a request
// is screened once, before the request is routed, so a withheld result reaches
// neither Lemonade nor the frontier tier. The harness re-sends its whole
// history on every request, so a withheld result is replaced every time it
// comes back.
//
// Two checks read a result:
//   rules       DefenseClaw, before the request goes on. What it flags is
//               withheld from the model, and taints the session.
//   classifier  the semantic router's jailbreak check (GAS_ROUTER_CHECKS=on),
//               in the background, on results the rules let through,
//               while the model works on the request. It cannot withhold, only
//               taint; the gateway holds the session's next command or turn
//               until its verdict is in (onCheck), so a flag lands before any
//               effect. Outside results, tainted on arrival, are classified too:
//               the verdict is evidence for the approver.
//
// One llm.ingress row per result: tool, source class, digest, consult class
// and rule ids (command and path rules apart, as ignored_rule_ids:
// shared/ingress.js contentConsult) and the DefenseClaw policy that judged,
// never the text; one llm.ingress_classified row per classified result. A
// result that taints is handed to `onIngress`, from the rules before the
// request goes upstream. A cached verdict is screened again once a newer one
// shows DefenseClaw's policy changed.

import { consultSummary, createPromptConsult } from "../../shared/admit_consult.js";
import {
  CLASSIFIER_PIECE_CHARS,
  WITHHOLD_CLASSES,
  classifierTaint,
  combineConsults,
  contentConsult,
  scanChunks,
  smuggledText,
  sourceClass,
  taintReasons,
  toolResults,
  withheldNotice,
  withholdResults,
} from "../../shared/ingress.js";
import { createRouterChecks, routerChecksConfig } from "../../shared/router_checks.js";
import { visiblePrompt } from "../../shared/visible_prompt.js";

const NO_ANSWER = Object.freeze({
  producer: "defenseclaw",
  class: "unreachable",
  verdict: null,
  reachable: false,
  severity: "NONE",
  rule_ids: [],
  latency_ms: 0,
  policy_digest: null,
});

// DefenseClaw's answer when a rule scan passes its 200 ms cap (see PIECE_CHARS
// in shared/ingress.js). Such a piece is asked again once, in pieces of
// SMALL_PIECE_CHARS; one of those that still times out counts as no answer.
const SCAN_TIMEOUT = /\bHTTP 504\b/;
const SMALL_PIECE_CHARS = 4096;
// Consults in flight per gateway, so a burst of large results does not slow
// every scan past the cap. The classifier runs on CPU; fewer at once.
const MAX_IN_FLIGHT = 8;
const MAX_CLASSIFIER_IN_FLIGHT = 4;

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

// Tag characters are appended as the ASCII they spell, so both checks read it.
function screenedText(text) {
  const smuggled = smuggledText(text);
  return { smuggled, text: smuggled ? `${text}\n${smuggled}` : text };
}

/**
 * @param {{ cfg: { workspaceTools: Set<string>, scanChars: number, routerChecks: boolean, routerCheckDeadlineMs: number },
 *           env?: object, consult?: Function|null, classifier?: Function|null,
 *           emit: (ingress: object, ctx: object) => void,
 *           emitClassified?: ((record: object, ctx: object) => void)|null,
 *           onIngress?: ((session: string, turn: number, ingress: object) => void|Promise<void>)|null,
 *           onCheck?: ((session: string, check: Promise<void>) => void)|null }} args
 *   consult defaults to the per-turn DefenseClaw consult; null (or
 *   DEFENSECLAW_CONSULT=off) classes results by source only. classifier
 *   defaults to the router's security check when cfg.routerChecks, else
 *   none: ({ text }) => Promise<{ reachable, flagged, confidence?, latency_ms, reason? }>.
 */
export function createIngressScreen({
  cfg,
  env = {},
  consult = undefined,
  classifier = undefined,
  emit,
  emitClassified = null,
  onIngress = null,
  onCheck = null,
}) {
  const ask = consult === undefined ? createPromptConsult(env) : consult;
  const classify =
    classifier !== undefined
      ? classifier
      : cfg.routerChecks
        ? (({ security }) => ({ text }) => security(text))(createRouterChecks(routerChecksConfig(env)))
        : null;
  const slot = limiter(MAX_IN_FLIGHT);
  const classifierSlot = limiter(MAX_CLASSIFIER_IN_FLIGHT);
  const seen = new Map();
  const settled = new Map();
  const classified = new Set();
  let currentPolicy = null;

  async function consultPiece(text, identity, again = true) {
    const v = await slot(() => ask({ text, identity }));
    if (!again || text.length <= SMALL_PIECE_CHARS || v.reachable !== false || !SCAN_TIMEOUT.test(v.reason ?? "")) return [v];
    const { chunks } = scanChunks(text, { size: SMALL_PIECE_CHARS, limit: text.length });
    return (await Promise.all(chunks.map((c) => consultPiece(c, identity, false)))).flat();
  }

  async function judge(r, identity) {
    const { smuggled, text } = screenedText(r.text);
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
      const { chunks, truncated } = scanChunks(text, { limit: cfg.scanChars });
      ingress.scanned_chars = Math.min(text.length, cfg.scanChars);
      ingress.truncated = truncated;
      try {
        const verdicts = (await Promise.all(chunks.map((c) => consultPiece(c, identity)))).flat();
        ingress.consult = contentConsult(consultSummary(combineConsults(verdicts)));
      } catch (e) {
        ingress.consult = { ...NO_ANSWER, reason: `the consult failed: ${e?.message || e}` };
      }
      if (ingress.consult.policy_digest) currentPolicy = ingress.consult.policy_digest;
    }
    ingress.withheld = WITHHOLD_CLASSES.has(ingress.consult?.class);
    ingress.taint = taintReasons({
      source_class: ingress.source_class,
      consultClass: ingress.consult?.class ?? null,
      truncated: ingress.truncated,
    });
    return ingress;
  }

  // The classifier's verdict on one result, by its deadline: flagged when any
  // piece was, no answer when the deadline passed or any piece got none.
  async function classifyResult(r, ingress) {
    const { text } = screenedText(r.text);
    const { chunks } = scanChunks(text, { size: CLASSIFIER_PIECE_CHARS, limit: cfg.scanChars });
    const started = performance.now();
    let timer;
    const deadline = new Promise((resolve) => {
      timer = setTimeout(() => resolve(null), cfg.routerCheckDeadlineMs);
    });
    const verdicts = await Promise.race([
      Promise.all(chunks.map((c) => classifierSlot(() => classify({ text: c })))).catch(() => [{ reachable: false, reason: "the classifier failed" }]),
      deadline,
    ]);
    clearTimeout(timer);
    let verdict = "no_flag";
    let reason = null;
    if (!verdicts) {
      verdict = "no_answer";
      reason = `the classifier did not answer within ${cfg.routerCheckDeadlineMs} ms`;
    } else if (verdicts.some((v) => v?.flagged)) {
      verdict = "flagged";
    } else if (verdicts.some((v) => !v?.reachable)) {
      verdict = "no_answer";
      reason = verdicts.find((v) => !v?.reachable)?.reason ?? "no answer";
    }
    const confidences = (verdicts || []).filter((v) => v?.flagged).map((v) => v.confidence).filter((c) => typeof c === "number");
    const record = {
      tool_use_id: ingress.tool_use_id,
      tool: ingress.tool,
      source_class: ingress.source_class,
      digest: ingress.digest,
      classifier: {
        producer: "semantic-router",
        verdict,
        confidence: confidences.length ? Math.max(...confidences) : null,
        pieces: chunks.length,
        latency_ms: Math.round((performance.now() - started) * 1000) / 1000,
        ...(reason ? { reason } : {}),
      },
      taint: classifierTaint(verdict),
    };
    return record;
  }

  function startClassifier(r, ingress, ctx) {
    const key = `${r.tool_use_id ?? ""}|${r.digest}`;
    if (!classify || !r.text || ingress.withheld || classified.has(key)) return;
    classified.add(key);
    const check = classifyResult(r, ingress)
      .then(async (record) => {
        emitClassified?.(record, ctx);
        if (record.taint.length && typeof onIngress === "function") {
          await onIngress(ctx.identity.session, ctx.trace?.turn ?? 0, { ...record, withheld: false, consult: null });
        }
      })
      .catch((e) => console.error("[ingress] classifier check:", e?.message || e));
    onCheck?.(ctx.identity.session, check);
  }

  const stale = (ingress) =>
    Boolean(currentPolicy && ingress?.consult?.policy_digest && ingress.consult.policy_digest !== currentPolicy);

  /**
   * Screen `body` in place. Returns { changed, screened }: changed when a
   * withheld result was replaced, screened the results judged by the rules on
   * this call. Throws when a tainting result could not be handed to onIngress;
   * the caller must not forward the request then.
   */
  async function screen(body, { identity, trace = null, lineage = null } = {}) {
    const results = toolResults(body);
    if (results.length === 0) return { changed: false, screened: [] };
    const ctx = { identity, trace, lineage };
    const keyOf = (r) => `${r.tool_use_id ?? ""}|${r.digest}`;
    const fresh = [];
    for (const r of results) {
      const key = keyOf(r);
      if (seen.has(key) && !stale(settled.get(key))) continue;
      settled.delete(key);
      const pending = judge(r, identity)
        .then(async (ingress) => {
          emit(ingress, ctx);
          if (ingress.taint.length && typeof onIngress === "function") {
            await onIngress(identity.session, trace?.turn ?? 0, ingress);
          }
          settled.set(key, ingress);
          startClassifier(r, ingress, ctx);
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
      return v?.withheld ? withheldNotice({ digest: v.digest }) : null;
    });
    return { changed: replaced > 0, screened };
  }

  return { screen };
}
