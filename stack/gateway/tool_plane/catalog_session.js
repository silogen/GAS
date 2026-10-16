// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One catalog admit per connector session. Trusted prompt is AXIS_TASK.
// Jev / Simple Jev selects labels only. Broker is the only mint.
// No AXIS_TASK → skip (Act I stays scripted; SWE-bench is one lease).

import { readFileSync } from "node:fs";

import { defaultCatalogPath, loadCatalogFile } from "../../shared/catalog.js";
import { decideBroker } from "../../shared/catalog_admit.js";
import { callJevLive } from "../../shared/jev_selector.js";
import { callLayaLocal } from "../../shared/laya_selector.js";
import { commitCatalogChildren } from "./broker.js";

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
    return callLayaLocal({
      catalog,
      state,
      threshold: Number(env.AXIS_JEV_THRESHOLD) || 0.7,
    });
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
    throw new Error("AXIS_TASK requires AXIS_JEV_REPLAY, JEV_LIVE=1, or AXIS_SELECTOR=laya");
  }
  const jev = JSON.parse(readFileSync(replayPath, "utf8"));
  if (jev.live === true) {
    throw new Error("AXIS_JEV_REPLAY must not set live=true");
  }
  return {
    ...jev,
    replay: true,
    live: false,
    state: state || jev.state,
  };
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

export async function runCatalogAdmit({
  sink,
  identity,
  env = {},
  consult = undefined,
  leaseIdFor = null,
} = {}) {
  const state = catalogTask(env);
  if (!state) {
    return { skipped: true, reason: "no_AXIS_TASK", authorities: [] };
  }
  try {
    const catalogPath = String(env.AXIS_CATALOG || "").trim() || defaultCatalogPath();
    const catalog = loadCatalogFile(catalogPath);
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
    const authorities = commitCatalogChildren(sink, {
      parent_lease_id: identity.lineage.lease_id,
      decisions: decided.decisions,
      leaseIdFor: leaseIdFor || leaseIdForFromEnv(env),
    });
    const event = {
      event: "axis.catalog.admit",
      time: Date.now() / 1000,
      identity: identity.identityBlock?.() || null,
      parent_lease_id: identity.lineage.lease_id,
      campaign_id: identity.lineage.campaign_id,
      state,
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
    return {
      skipped: false,
      ...decided,
      authorities,
      jev_source: event.jev_source,
      replay: jev.replay === true,
      live: jev.live === true,
    };
  } catch (e) {
    return {
      skipped: false,
      error: e.message || String(e),
      authorities: [],
    };
  }
}
