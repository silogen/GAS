// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-turn classification on the inference plane. The proxy is the only
// component that sees the user's prompt, so it classifies each new user turn
// (catalog + JEV → one envelope) and PROPOSES it. The proposal is written to the
// ledger as an `llm.turn_classified` event (see server.js); the connector's
// broker reads it and is the only component that mints STATE. JEV proposes, the
// broker grants — the invariant is unchanged; this is just the propose half.
//
// Privacy: only the envelope/category/approval and a digest of the JEV scores
// are emitted — never the prompt text. Fail-closed: any error resolves to the
// narrowest envelope (ReadOnly), so a classification outage can never widen a
// turn's capability.

import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

import { assertCatalog, defaultCatalogPath, loadCatalogFile } from "../../shared/catalog.js";
import { decideBroker, classifyTurnEnvelope, holdUnconfirmed } from "../../shared/catalog_admit.js";
import { isProduction, selectorSetting } from "../../shared/gas_profile.js";
import { callJevLive } from "../../shared/jev_selector.js";
import { callLayaLocal, layaSelectionFromEnv } from "../../shared/laya_selector.js";
import { callLlmSelector } from "../../shared/llm_selector.js";
import { consultSummary, createPromptConsult } from "../../shared/admit_consult.js";
import { assertReplayMatchesPrompt } from "../../shared/selector_replay.js";
import { visiblePrompt } from "../../shared/visible_prompt.js";

function flag(env, key) {
  const v = env?.[key];
  return v === "1" || v === "true";
}

// Deterministic keyword classifier (a "Simple Jev" local fallback), used when
// live JEV / a replay file is unavailable — e.g. GAS_SELECTOR=keyword.
// Maps prompt keywords to catalog labels and emits JEV-shaped noul scores, so
// the same decideBroker + classifyTurnEnvelope governance path applies (e.g.
// Remediation still require_approval). Not calibrated weights; deterministic.
const TESTING_KEYWORDS = ["test", "run ", "reproduc", "pytest", "build", "check", "verif", "execute", "compile"];
const REMEDIATION_KEYWORDS = ["fix", "apply", "patch", "remediat", "implement", "write ", "modif", "edit", "deploy", "change", "create ", "add "];
const KEYWORDS = {
  Investigation: ["investigat", "read", "look", "inspect", "analy", "examine", "understand", "review", "diagnos", "logs", "trace", "cat "],
  Testing: TESTING_KEYWORDS,
  Remediation: REMEDIATION_KEYWORDS,
  // The interactive catalog's one row for both (catalog/interactive.catalog.json).
  Development: [...TESTING_KEYWORDS, ...REMEDIATION_KEYWORDS],
  Research: ["research", "documentation", "background", "learn about"],
};

function keywordScores(catalog, text) {
  const t = String(text || "").toLowerCase();
  const questions = {};
  for (const row of catalog.rows) {
    const kws = KEYWORDS[row.label] || [];
    const hits = kws.reduce((n, k) => n + (t.includes(k) ? 1 : 0), 0);
    questions[row.label] = { noul: hits > 0 ? Math.min(0.95, 0.75 + 0.05 * hits) : 0.1 };
  }
  return { questions, threshold: 0.7, replay: true, live: false, source: "keyword" };
}

async function loadScores({ catalog, state, env }) {
  if (flag(env, "JEV_LIVE") || flag(env, "AXIS_JEV_LIVE")) {
    return callJevLive({
      catalog,
      state,
      threshold: Number(env.AXIS_JEV_THRESHOLD) || 0.7,
    });
  }
  const replayPath = String(env.AXIS_JEV_REPLAY || "").trim();
  if (!replayPath) {
    throw new Error("turn classify needs AXIS_JEV_REPLAY or JEV_LIVE=1");
  }
  const jev = JSON.parse(readFileSync(replayPath, "utf8"));
  if (jev.live === true) {
    throw new Error("AXIS_JEV_REPLAY must not set live=true");
  }
  assertReplayMatchesPrompt(jev, state);
  return { ...jev, replay: true, live: false, state: state || jev.state };
}

function promptDigest(text) {
  return `sha256:${createHash("sha256").update(String(text || "")).digest("hex")}`;
}

function classifyMode(env) {
  const set = selectorSetting(env);
  if (set) return set;
  return isProduction(env) ? "llm" : "";
}

/** No classifier is configured: every turn fails closed to ReadOnly. Off a
 *  production profile with no GAS_SELECTOR, AXIS_JEV_REPLAY or JEV_LIVE. */
export function classifierUnset(env = process.env) {
  return classifyMode(env) === "" && !flag(env, "JEV_LIVE") && !flag(env, "AXIS_JEV_LIVE") && !String(env.AXIS_JEV_REPLAY || "").trim();
}

/** Digest of the JEV scores — audits WHAT was classified without storing the prompt. */
function scoresDigest(jev) {
  try {
    const q = jev?.questions || {};
    const norm = Object.keys(q)
      .sort()
      .map((k) => `${k}:${q[k]?.noul ?? q[k]?.score ?? 0}`)
      .join(",");
    return `sha256:${createHash("sha256").update(norm).digest("hex")}`;
  } catch {
    return null;
  }
}

// Match complete phrases. Unrecognized text (including task references and
// status questions) must go through ordinary classification.
const RETRY_ACTION = /(?:try (?:it )?again|retry|continue|proceed|resume|go ahead|go on|keep going|carry on)(?: now)?(?: please)?/;
const RETRY_PHRASE = new RegExp(
  `^(?:(?:please|you can) )?${RETRY_ACTION.source}$|^(?:can|could) you (?:please )?${RETRY_ACTION.source}\\??$`,
);
const APPROVAL_NOTICE = /^(?:approved|(?:the )?approver (?:has )?approved it|(?:the )?approval (?:has been |was |is )?granted|it(?:'s(?: been)?| is| has been| was) approved)(?: now)?$/;
const ACKNOWLEDGMENT = /^(?:ok(?:ay)?|yes|sure|thanks|thank you)[,.!]? /;

/** Does the developer's message name no new work ("try again", "the approver has approved it")? */
export function namesNoNewWork(text) {
  const prompt = String(text || "").trim().toLowerCase().replace(/’/g, "'").replace(/\s+/g, " ")
    .replace(/[.!]$/, "").replace(ACKNOWLEDGMENT, "");
  if (RETRY_PHRASE.test(prompt) || APPROVAL_NOTICE.test(prompt)) return true;
  const separator = /[,.!] /.exec(prompt);
  return separator !== null && APPROVAL_NOTICE.test(prompt.slice(0, separator.index)) &&
    RETRY_PHRASE.test(prompt.slice(separator.index + separator[0].length));
}

/**
 * Classify one user turn's prompt into a single envelope proposal.
 * `catalog` is the gateway's startup copy; null fails closed. Omitted, the
 * file at AXIS_CATALOG is read on every call. trace and lineage are the
 * turn's, for the DefenseClaw consult on the prompt.
 * @returns {Promise<{envelope, category, approval, egress, scores_digest, source, continuation}>}
 *   Fail-closed to ReadOnly on any error. continuation: the whole prompt
 *   matches a retry or approval notice, and may inherit the previous turn's
 *   classification if the prompt check doesn't veto it or require confirmation.
 */
export async function classifyTurn(
  promptText,
  env = process.env,
  { consult = undefined, identity = null, catalog: gatewayCatalog = undefined, trace = null, lineage = null } = {},
) {
  const failClosed = {
    envelope: "ReadOnly",
    category: null,
    approval: "allow",
    egress: [],
    scores_digest: null,
    source: "fail_closed",
    // true when the classifier ran out of time, as opposed to an empty prompt
    // (empty) or a broken replay: readOnlyWhy tells the developer which.
    timed_out: false,
    // true when no classifier is configured (classifierUnset): told the same way.
    unset: false,
    cross_check: null,
    decisions: [],
    task_digest: null,
    task_source: "chat",
    continuation: false,
  };
  try {
    const prompt = String(promptText || "").trim();
    const { text: state, hidden } = visiblePrompt(prompt);
    if (!state) return { ...failClosed, empty: true };
    const catalog =
      gatewayCatalog === undefined
        ? loadCatalogFile(String(env.AXIS_CATALOG || "").trim() || defaultCatalogPath())
        : assertCatalog(gatewayCatalog);
    const mode = classifyMode(env);
    const askConsult = consult === undefined ? createPromptConsult(env, { role: "prompt" }) : consult;
    const started = performance.now();
    const consulted = askConsult ? askConsult({ text: prompt, identity, trace, lineage }) : Promise.resolve(null);
    let jev;
    if (mode === "keyword") {
      jev = keywordScores(catalog, state);
    } else if (mode === "laya") {
      jev = await callLayaLocal({ catalog, state, ...layaSelectionFromEnv(env) });
    } else if (mode === "llm") {
      jev = await callLlmSelector({ catalog, state, env });
    } else {
      jev = await loadScores({ catalog, state, env });
    }
    const verdict = await consulted;
    const decided = holdUnconfirmed(decideBroker({ catalog, jev, consult: verdict }), catalog, jev.cross_check);
    const turn = classifyTurnEnvelope(decided);
    return {
      ...turn,
      scores_digest: scoresDigest(jev),
      source: jev.source || (jev.replay ? "replay" : "live"),
      cross_check: jev.cross_check ?? null,
      decisions: decided.decisions || [],
      task_digest: promptDigest(prompt),
      task_source: "chat",
      consult: consultSummary(verdict),
      classify_ms: Math.round(performance.now() - started),
      hidden_chars: hidden,
      continuation: namesNoNewWork(prompt),
    };
  } catch (err) {
    return { ...failClosed, timed_out: isTimeout(err), unset: classifierUnset(env) };
  }
}

/** A classifier that did not answer in time: a fetch or LAYA timeout. */
export function isTimeout(err) {
  return err?.name === "TimeoutError" || err?.name === "AbortError" || /timed? ?out/i.test(String(err?.message ?? ""));
}

/**
 * Why a classified turn runs ReadOnly though no catalog row made it so, or
 * null: "timed_out", "unset", "empty" or "failed" (the classifier failed closed),
 * "consult_veto" (the prompt check vetoed it) or "no_row" (no row was
 * picked). A turn a ReadOnly row was picked for is not narrowed, nor is one
 * that asked for more (a held turn acts ReadOnly, and describeHold says why).
 */
export function readOnlyWhy(cls) {
  if (!cls || cls.envelope !== "ReadOnly") return null;
  if (cls.source === "fail_closed") return cls.timed_out ? "timed_out" : cls.unset ? "unset" : cls.empty ? "empty" : "failed";
  if (cls.category === "consult_veto") return "consult_veto";
  if (cls.category) return null;
  return "no_row";
}
