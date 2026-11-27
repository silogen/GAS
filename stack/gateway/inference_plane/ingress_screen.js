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
//   classifier  the semantic router's jailbreak check (GAS_ROUTER_CHECKS=on,
//               experimental),
//               in the background, on results the rules let through,
//               while the model works on the request. It cannot withhold, only
//               taint; the gateway holds the session's next command or turn
//               until its verdict is in (onCheck), so a flag lands before any
//               effect. Outside results, tainted on arrival, are classified too:
//               the verdict is evidence for the approver.
//   fallback    the same check, before the request goes on, for a WebFetch
//               page from a trusted prefix the rules gave no answer on
//               (GAS_INGRESS_FALLBACK=router): no flag passes it untainted,
//               a flag withholds it and taints, no answer leaves it as the
//               rules' no answer left it. Nothing else gets it: the check
//               reads for instruction overrides, not for keys or personal
//               data. A WebFetch refusal or failure is GAS's own words and
//               is not sent to either check.
//
// One llm.ingress row per result: tool, source class, digest, consult class
// and rule ids (command and path rules apart, as ignored_rule_ids:
// shared/ingress.js contentConsult) and the DefenseClaw policy that judged,
// never the text; one llm.ingress_classified row per classified result. A
// result that taints is handed to `onIngress`, from the rules before the
// request goes upstream. A cached verdict is screened again once a newer one
// shows DefenseClaw's policy changed.

import { consultConfig, consultSummary, createPromptConsult } from "../../shared/admit_consult.js";
import { isProduction } from "../../shared/gas_profile.js";
import { toolNaming } from "../../shared/harness_profile.js";
import {
  MESSAGE_SHAPES,
  SOURCE_CLASS,
  TRUSTED_ORIGIN,
  classifierTaint,
  combineConsults,
  consultMatched,
  consultTimedOut,
  contentConsult,
  ingressConfig,
  ingressDigest,
  scanChunks,
  smuggledText,
  sourceClass,
  taintReasons,
  withheldNotice,
  withholdResults,
  withholds,
} from "../../shared/ingress.js";
import { byDeadline, createRouterChecks, routerChecksConfig } from "../../shared/router_checks.js";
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
// A piece that passed GAS's own deadline (DEFENSECLAW_TIMEOUT_MS) is asked
// again once as it is. No answer in time withholds the result
// (shared/ingress.js consultTimedOut).
const SCAN_TIMEOUT = /\bHTTP 504\b/;
const DEADLINE_PASSED = /\bdid not answer within \d+ ms\b/;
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

// What the gateway's file tools put in front of each line (tool_plane/file_tools.js):
// read numbers it as cat -n does; write and edit return a unified diff, whose
// lines start with +, - or a space.
const LINE_NUMBER = /^ *\d+\t/gm;
const DIFF_MARK = /^[-+ ]/gm;

// Tag characters are appended as the ASCII they spell, so both checks read it.
// A file tool's result is checked without what the gateway put in front of
// each line, so a rule that spans lines still matches across them.
function screenedText(text, marks = null) {
  const plain = marks ? text.replace(marks, "") : text;
  const smuggled = smuggledText(plain);
  return { smuggled, text: smuggled ? `${plain}\n${smuggled}` : plain };
}

/**
 * Throws when GAS_INGRESS is on and nothing would read tool results: no
 * DefenseClaw consult (createPromptConsult's default) and no router check.
 * Refused in dev mode too, as production refuses ingress without the consult.
 * It reads env only, so a gateway calls it before it opens its ledger.
 */
export function assertIngressReadable(env) {
  const cfg = ingressConfig(env, { production: isProduction(env) });
  if (!cfg.enabled || cfg.routerChecks || consultConfig(env).mode !== "off") return;
  throw new Error(
    "GAS_INGRESS=on, but nothing would read tool results: set DEFENSECLAW_CONSULT=enforce (DefenseClaw reads them) " +
      "or GAS_ROUTER_CHECKS=on (the router's security check does), or set GAS_INGRESS=off",
  );
}

/**
 * @param {{ cfg: { workspaceTools: Set<string>, scanChars: number, routerChecks: boolean, routerCheckDeadlineMs: number, routerFallback?: boolean },
 *           env?: object, consult?: Function|null, classifier?: Function|null, fallback?: Function|null,
 *           emit: (ingress: object, ctx: object) => void,
 *           emitClassified?: ((record: object, ctx: object) => void)|null,
 *           onIngress?: ((session: string, turn: number, ingress: object) => void|Promise<void>)|null,
 *           onCheck?: ((session: string, check: Promise<void>) => void)|null,
 *           trustedOrigin?: ((r: { tool: string|null, digest: string, tool_use_id: string|null }) => string|boolean|null)|null }} args
 *   consult defaults to the per-turn DefenseClaw consult; null (or
 *   DEFENSECLAW_CONSULT=off) classes results by source only. classifier
 *   defaults to the router's security check when cfg.routerChecks, else
 *   none: ({ text, signal }) => Promise<{ reachable, flagged, confidence?, pieces?, latency_ms, reason? }>;
 *   `signal` aborts at the deadline. fallback is the same kind of check,
 *   by default the classifier's router when cfg.routerFallback, else none.
 *   trustedOrigin says why a WebFetch result does not taint by origin
 *   (TRUSTED_ORIGIN, gateway/web_fetch.js), or null; true counts as a page.
 */
export function createIngressScreen({
  cfg,
  env = {},
  consult = undefined,
  classifier = undefined,
  fallback = undefined,
  emit,
  emitClassified = null,
  onIngress = null,
  onCheck = null,
  trustedOrigin = null,
}) {
  const ask = consult === undefined ? createPromptConsult(env) : consult;
  let router = null;
  const routerCheck = () => {
    router ??= (({ security }) => ({ text, signal }) => security(text, { signal }))(createRouterChecks(routerChecksConfig(env)));
    return router;
  };
  const classify = classifier !== undefined ? classifier : cfg.routerChecks ? routerCheck() : null;
  const standIn = fallback !== undefined ? fallback : cfg.routerFallback ? (classify ?? routerCheck()) : null;
  const originOf = (r) => {
    const o = trustedOrigin?.(r);
    return o === TRUSTED_ORIGIN.ownWords ? o : o ? TRUSTED_ORIGIN.page : null;
  };
  const slot = limiter(MAX_IN_FLIGHT);
  const naming = toolNaming({ profile: cfg.harness, server: cfg.mcpServerName ?? "axis" });
  const lineMarks = new Map(
    [
      ["read", LINE_NUMBER],
      ["write", DIFF_MARK],
      ["edit", DIFF_MARK],
    ].flatMap(([tool, mark]) => naming.names(tool).map((name) => [name, mark])),
  );
  const seen = new Map();
  const settled = new Map();
  const classified = new Set();
  let currentPolicy = null;

  async function consultPiece(text, identity, trace, again = true) {
    const v = await slot(() => ask({ text, identity, trace }));
    if (!again || v.reachable !== false) return [v];
    if (DEADLINE_PASSED.test(v.reason ?? "")) return consultPiece(text, identity, trace, false);
    if (text.length <= SMALL_PIECE_CHARS || !SCAN_TIMEOUT.test(v.reason ?? "")) return [v];
    const { chunks } = scanChunks(text, { size: SMALL_PIECE_CHARS, limit: text.length });
    return (await Promise.all(chunks.map((c) => consultPiece(c, identity, trace, false)))).flat();
  }

  async function judge(r, identity, trace = null) {
    const { smuggled, text } = screenedText(r.text, lineMarks.get(r.tool));
    const origin = originOf(r);
    const ingress = {
      tool_use_id: r.tool_use_id,
      tool: r.tool,
      source_class: r.source_class ?? sourceClass(r.tool, cfg.workspaceTools),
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
    if (ask && r.text && origin !== TRUSTED_ORIGIN.ownWords) {
      const { chunks, truncated } = scanChunks(text, { limit: cfg.scanChars });
      ingress.scanned_chars = Math.min(text.length, cfg.scanChars);
      ingress.truncated = truncated;
      try {
        const verdicts = (await Promise.all(chunks.map((c) => consultPiece(c, identity, trace)))).flat();
        ingress.consult = contentConsult(consultSummary(combineConsults(verdicts)));
      } catch (e) {
        ingress.consult = { ...NO_ANSWER, reason: `the consult failed: ${e?.message || e}` };
      }
      if (ingress.consult.policy_digest) currentPolicy = ingress.consult.policy_digest;
    }
    ingress.withheld = withholds(ingress.consult);
    ingress.trusted_origin = origin !== null;
    if (origin === TRUSTED_ORIGIN.ownWords) ingress.own_words = true;
    let consultClass = ingress.consult?.class ?? null;
    let timedOut = consultTimedOut(ingress.consult);
    if (standIn && origin === TRUSTED_ORIGIN.page && consultClass === "unreachable" && !consultMatched(ingress.consult)) {
      ingress.fallback = await routerVerdict(standIn, text);
      if (ingress.fallback.verdict === "no_flag") {
        ingress.withheld = false;
        consultClass = null;
        timedOut = false;
      } else if (ingress.fallback.verdict === "flagged") {
        ingress.withheld = true;
      }
    }
    ingress.taint = taintReasons({
      source_class: ingress.source_class,
      consultClass,
      truncated: ingress.truncated,
      trusted_origin: ingress.trusted_origin,
      timedOut,
      matched: consultMatched(ingress.consult),
    });
    if (ingress.fallback?.verdict === "flagged") ingress.taint.push(...classifierTaint("flagged"));
    return ingress;
  }

  // The router's verdict on as much of `text` as the rules read, by the
  // deadline: flagged, no flag, or no answer (the deadline passed, or part of
  // it got none).
  async function routerVerdict(check, text) {
    const started = performance.now();
    const ms = cfg.routerCheckDeadlineMs;
    const v = await byDeadline(
      (signal) => Promise.resolve(check({ text: text.slice(0, cfg.scanChars), signal })).catch(() => ({ reachable: false, reason: "the classifier failed" })),
      ms,
      `the classifier did not answer within ${ms} ms`,
    );
    const verdict = v?.flagged ? "flagged" : v?.reachable ? "no_flag" : "no_answer";
    const reason = verdict === "no_answer" ? (v?.reason ?? "no answer") : null;
    return {
      producer: "semantic-router",
      verdict,
      confidence: verdict === "flagged" && typeof v.confidence === "number" ? v.confidence : null,
      pieces: typeof v?.pieces === "number" ? v.pieces : null,
      latency_ms: Math.round((performance.now() - started) * 1000) / 1000,
      ...(reason ? { reason } : {}),
    };
  }

  async function classifyResult(r, ingress) {
    const { text } = screenedText(r.text, lineMarks.get(r.tool));
    const classifier = await routerVerdict(classify, text);
    return {
      tool_use_id: ingress.tool_use_id,
      tool: ingress.tool,
      source_class: ingress.source_class,
      digest: ingress.digest,
      classifier,
      taint: classifierTaint(classifier.verdict),
    };
  }

  function startClassifier(r, ingress, ctx) {
    const key = `${r.tool_use_id ?? ""}|${r.digest}`;
    if (!classify || !r.text || ingress.withheld || ingress.own_words || ingress.fallback || classified.has(key)) return;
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
  async function screen(body, { identity, trace = null, lineage = null, requestSeq = null, shape = MESSAGE_SHAPES } = {}) {
    const results = shape.toolResults(body);
    if (results.length === 0) return { changed: false, screened: [] };
    const ctx = { identity, trace, lineage, requestSeq };
    const keyOf = (r) => `${r.tool_use_id ?? ""}|${r.digest}`;
    const fresh = [];
    for (const r of results) {
      const key = keyOf(r);
      if (seen.has(key) && !stale(settled.get(key))) continue;
      settled.delete(key);
      const pending = judge(r, identity, trace)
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
    const replaced = withholdResults(
      body,
      results,
      (r) => {
        const v = verdicts.get(r);
        return v?.withheld ? withheldNotice({ digest: v.digest, consult: v.fallback?.verdict === "flagged" ? null : v.consult }) : null;
      },
      shape,
    );
    return { changed: replaced > 0, screened };
  }

  /**
   * Screen, in place, the summary a compacted conversation starts with (its
   * first message). The harness wrote it from everything the model had read,
   * results included, so it is judged as a result of the workspace: it taints
   * on the rules' word only, and when they withhold it the model gets a notice
   * instead. Returns { changed, ingress }; throws like screen().
   */
  async function screenSummary(body, { identity, trace = null, lineage = null, requestSeq = null } = {}) {
    const first = body?.messages?.[0];
    const text = textOfContent(first?.content);
    const r = { tool_use_id: null, tool: SUMMARY_TOOL, text, digest: ingressDigest(text), source_class: SOURCE_CLASS.workspace };
    const ctx = { identity, trace, lineage, requestSeq };
    const ingress = await judge(r, identity, trace);
    emit(ingress, ctx);
    if (ingress.taint.length && typeof onIngress === "function") {
      await onIngress(identity.session, trace?.turn ?? 0, ingress);
    }
    startClassifier(r, ingress, ctx);
    if (ingress.withheld) first.content = [{ type: "text", text: summaryWithheldNotice(ingress.digest, ingress.consult) }];
    return { changed: ingress.withheld, ingress };
  }

  return { screen, screenSummary, checks: { consult: Boolean(ask), router: Boolean(classify) } };
}

/** The tool name a compaction summary is recorded under on llm.ingress. */
export const SUMMARY_TOOL = "compaction_summary";

function textOfContent(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content.filter((b) => b?.type === "text" && typeof b.text === "string").map((b) => b.text).join("\n");
}

function summaryWithheldNotice(digest, consult = null) {
  if (consultTimedOut(consult)) {
    const nothing = consultMatched(consult) ? "" : " Nothing was found in it.";
    return `[withheld by GAS (${digest}): the summary of this conversation could not be checked in time, so it was not passed to the model.${nothing}]`;
  }
  return `[withheld by GAS (${digest}): the summary of this conversation was not passed to the model. Do not try to recover it another way.]`;
}
