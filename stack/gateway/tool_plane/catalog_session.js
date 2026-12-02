// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One catalog admit per connector session. Trusted prompt is AXIS_TASK.
// Jev / Simple Jev selects labels only. Broker is the only mint.
// No AXIS_TASK → skip (Act I stays scripted; SWE-bench is one lease).

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { assertCatalog, defaultCatalogPath, loadCatalogFile } from "../../shared/catalog.js";
import { capMintForTaint, decideBroker } from "../../shared/catalog_admit.js";
import { ENVELOPE, normalizeEnvelope } from "../../shared/envelope_policy.js";
import { callJevLive } from "../../shared/jev_selector.js";
import { callLayaLocal, layaSelectionFromEnv } from "../../shared/laya_selector.js";
import { callLlmSelector } from "../../shared/llm_selector.js";
import { assertReplayMatchesPrompt } from "../../shared/selector_replay.js";
import { commitCatalogChildren } from "./broker.js";
import { otelEnvelope } from "./otel.js";
import { newSpanId } from "./trace.js";

function flag(env, key) {
  const v = env?.[key];
  return v === "1" || v === "true";
}

export function catalogTask(env = {}) {
  return String(env.AXIS_TASK || "").trim();
}

export async function loadJevScores({ catalog, state, env = {} }) {
  // Open-source, LOCAL System-1 selector (preferred: the prompt never leaves the
  // box). Selected by AXIS_SELECTOR=laya or LAYA=1.
  if (env.AXIS_SELECTOR === "laya" || flag(env, "LAYA")) {
    return callLayaLocal({ catalog, state, ...layaSelectionFromEnv(env) });
  }
  if (env.AXIS_SELECTOR === "llm") {
    return callLlmSelector({ catalog, state, env });
  }
  if (flag(env, "JEV_LIVE") || flag(env, "AXIS_JEV_LIVE")) {
    return callJevLive({
      catalog,
      state,
      threshold: Number(env.AXIS_JEV_THRESHOLD) || 0.7,
    });
  }
  const replayPath = String(env.AXIS_JEV_REPLAY || "").trim();
  if (!replayPath) {
    throw new Error("AXIS_TASK requires AXIS_JEV_REPLAY, JEV_LIVE=1, or AXIS_SELECTOR=laya|llm");
  }
  const jev = JSON.parse(readFileSync(replayPath, "utf8"));
  if (jev.live === true) {
    throw new Error("AXIS_JEV_REPLAY must not set live=true");
  }
  assertReplayMatchesPrompt(jev, state);
  return {
    ...jev,
    replay: true,
    live: false,
    state: state || jev.state,
  };
}

function promptDigest(text) {
  return `sha256:${createHash("sha256").update(String(text || "")).digest("hex")}`;
}

function emitAdmit(sink, identity, {
  parent_lease_id,
  task_digest,
  task_source,
  jev,
  authorities,
}) {
  const event = {
    event: "axis.catalog.admit",
    time: Date.now() / 1000,
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    identity: identity.identityBlock?.() || null,
    parent_lease_id,
    campaign_id: identity.lineage.campaign_id,
    task_digest,
    task_source,
    jev_source: jev.source || (jev.replay ? "replay" : "unknown"),
    replay: jev.replay === true,
    live: jev.live === true,
    authorities: authorities.map((a) => ({
      role_id: a.role_id ?? null,
      label: a.label,
      action: a.action,
      mint: a.mint === true,
      lease_id: a.lease_id || null,
      envelope: a.envelope ?? null,
      reason: a.reason || null,
    })),
  };
  if (typeof sink?.emit === "function") sink.emit(event);
  return event;
}

function loadConsult(env = {}) {
  const path = String(env.AXIS_CONSULT_REPLAY || "").trim();
  if (!path) return null;
  return JSON.parse(readFileSync(path, "utf8"));
}

function leaseIdForFromEnv(env = {}) {
  const raw = String(env.AXIS_CATALOG_LEASE_MAP || "").trim();
  if (!raw) return null;
  const map = JSON.parse(raw);
  return (label) => map[label] || null;
}

/** `catalog` is the gateway's startup copy; null admits nothing. Omitted, the
 *  file at AXIS_CATALOG is read here. */
export async function runCatalogAdmit({
  sink,
  identity,
  env = {},
  consult = undefined,
  leaseIdFor = null,
  catalog: gatewayCatalog = undefined,
} = {}) {
  const state = catalogTask(env);
  if (!state) {
    return { skipped: true, reason: "no_AXIS_TASK", authorities: [] };
  }
  try {
    const catalog =
      gatewayCatalog === undefined
        ? loadCatalogFile(String(env.AXIS_CATALOG || "").trim() || defaultCatalogPath())
        : assertCatalog(gatewayCatalog);
    const jev = await loadJevScores({ catalog, state, env });
    const decided = decideBroker({
      catalog,
      jev,
      consult: consult === undefined ? loadConsult(env) : consult,
    });
    if (decided.outcome !== "decide") {
      return {
        skipped: false,
        ...decided,
        authorities: [],
        jev_source: jev.source || (jev.replay ? "replay" : jev.source),
      };
    }
    // A session tainted before its admit (the unified gateway's project memory
    // taint) mints nothing a tainted session may not hold.
    const tainted = Boolean(identity.taint && !identity.taint.cleared);
    const authorities = commitCatalogChildren(sink, {
      parent_lease_id: identity.lineage.lease_id,
      decisions: tainted ? capMintForTaint(decided.decisions) : decided.decisions,
      leaseIdFor: leaseIdFor || leaseIdForFromEnv(env),
      presented_lease_id: identity.presentedLeaseId ?? null,
      env,
    });
    const event = emitAdmit(sink, identity, {
      parent_lease_id: identity.lineage.lease_id,
      task_digest: promptDigest(state),
      task_source: "launcher",
      jev,
      authorities,
    });
    return {
      skipped: false,
      ...decided,
      authorities,
      jev_source: event.jev_source,
      replay: jev.replay === true,
      live: jev.live === true,
      task_source: "launcher",
    };
  } catch (e) {
    return {
      skipped: false,
      error: e.message || String(e),
      authorities: [],
    };
  }
}

/**
 * Mint catalog children under a turn lease. `decisions` come from classifyTurn
 * (already scored). The turn envelope caps how wide a child may be.
 */
export function commitTurnCatalogAdmit({
  sink,
  identity,
  decisions = [],
  parent_lease_id,
  maxEnvelope = null,
  jev_source = "unknown",
  replay = false,
  live = false,
  task_digest = null,
  task_source = "chat",
  leaseIdFor = null,
  env = {},
} = {}) {
  const jev = { source: jev_source, replay, live };
  const authorities = commitCatalogChildren(sink, {
    parent_lease_id: parent_lease_id || identity.lineage.lease_id,
    decisions,
    leaseIdFor: leaseIdFor || leaseIdForFromEnv(env),
    maxEnvelope,
    presented_lease_id: identity.presentedLeaseId ?? null,
    env,
  });
  const event = emitAdmit(sink, identity, {
    parent_lease_id: parent_lease_id || identity.lineage.lease_id,
    task_digest,
    task_source,
    jev,
    authorities,
  });
  return {
    skipped: false,
    authorities,
    jev_source: event.jev_source,
    replay,
    live,
    task_source,
    task_digest,
  };
}

/** `leaseId` is a catalog child the session's AXIS_TASK admit minted. */
export function launcherChild(catalogAdmit, leaseId) {
  if (!leaseId || catalogAdmit?.task_source !== "launcher") return false;
  return (catalogAdmit.authorities || []).some((a) => a.mint && a.lease_id === leaseId);
}

/** The session's AXIS_TASK children whose envelope may change files:
 *  { lease_id } when there is one, { ambiguous: [lease ids] } when more, else null. */
export function launcherWorkChild(catalogAdmit) {
  if (catalogAdmit?.task_source !== "launcher") return null;
  const ids = (catalogAdmit.authorities || [])
    .filter((a) => a.mint && a.lease_id && normalizeEnvelope(a.envelope) !== ENVELOPE.ReadOnly)
    .map((a) => a.lease_id);
  if (!ids.length) return null;
  return ids.length === 1 ? { lease_id: ids[0] } : { ambiguous: ids };
}

/** Chat classification owns admit unless LEMON_CLASSIFY=off; AXIS_TASK is launcher-only. */
export function sessionAdmitSkippedForClassify(env = {}) {
  return env.LEMON_CLASSIFY !== "off";
}
