// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Inference runtime health for the device sampler: is the local Lemonade
// answering, with which model loaded, is the semantic router answering, and
// is DefenseClaw. Probed once per sampler tick, so the ledger shows the
// runtimes' state whether or not any request is served.
//
//   Lemonade     GET <LEMON_UPSTREAM>/api/v1/health  -> { status, model_loaded };
//                down when it is the selector's port and AXIS_SELECTOR_UID
//                does not answer it (shared/selector_owner.js)
//   router       GET <SEMANTIC_ROUTER_URL>/health   only when LEMON_ROUTER=on;
//                otherwise its columns are null (not configured, not "down")
//   DefenseClaw  GET <DEFENSECLAW_URL>/health       only when
//                DEFENSECLAW_CONSULT=enforce; otherwise null
//
// Config:
//   RUNTIME_HEALTH=off           no probes; every health column is null
//   LEMONADE_HEALTH_URL          override the Lemonade health URL
//   RUNTIME_HEALTH_TIMEOUT_MS    per probe, default 2000

import { consultConfig } from "../../shared/admit_consult.js";
import { llmSelectorConfig } from "../../shared/llm_selector.js";
import { selectorPortFetch } from "../../shared/selector_owner.js";

const DEFAULT_TIMEOUT_MS = 2_000;

const EMPTY = Object.freeze({
  lemonade_up: null,
  lemonade_ms: null,
  lemonade_model: null,
  router_up: null,
  router_ms: null,
  defenseclaw_up: null,
  defenseclaw_ms: null,
});

export function runtimeHealthConfig(env = process.env) {
  const upstream = (env.LEMON_UPSTREAM || "http://127.0.0.1:13305").replace(/\/+$/, "");
  const routerUrl = (env.SEMANTIC_ROUTER_URL || "http://127.0.0.1:8088").replace(/\/+$/, "");
  const consult = consultConfig(env);
  const timeout = Number(env.RUNTIME_HEALTH_TIMEOUT_MS);
  return {
    enabled: env.RUNTIME_HEALTH !== "off",
    lemonadeUrl: env.LEMONADE_HEALTH_URL || `${upstream}/api/v1/health`,
    routerUrl: env.LEMON_ROUTER === "on" ? `${routerUrl}/health` : null,
    defenseclawUrl: consult.mode === "enforce" ? `${consult.url}/health` : null,
    timeoutMs: Number.isFinite(timeout) && timeout > 0 ? timeout : DEFAULT_TIMEOUT_MS,
  };
}

async function probe(fetchImpl, url, timeoutMs, clock) {
  const t0 = clock();
  try {
    const res = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs) });
    const ms = Math.round((clock() - t0) * 10) / 10;
    let body = null;
    try {
      body = await res.json();
    } catch (e) {
      if (!(e instanceof SyntaxError)) throw e;
    }
    return { up: res.ok, ms: res.ok ? ms : null, body };
  } catch {
    return { up: false, ms: null, body: null };
  }
}

/**
 * Returns { latest(), refresh() } or null when RUNTIME_HEALTH=off.
 * refresh() probes and never rejects; latest() is the last result, all null
 * before the first refresh. `fetchImpl` and `clock` (ms) are injectable.
 */
export function createRuntimeHealth({
  env = process.env,
  fetchImpl = globalThis.fetch,
  clock = () => performance.now(),
} = {}) {
  const cfg = runtimeHealthConfig(env);
  if (!cfg.enabled || typeof fetchImpl !== "function") return null;
  let last = EMPTY;
  const optional = (url) => (url ? probe(fetchImpl, url, cfg.timeoutMs, clock) : null);
  const lemonadeFetch = selectorPortFetch(env, llmSelectorConfig(env).baseUrl, fetchImpl);
  return {
    latest: () => last,
    async refresh() {
      const [lem, router, dc] = await Promise.all([
        probe(lemonadeFetch, cfg.lemonadeUrl, cfg.timeoutMs, clock),
        optional(cfg.routerUrl),
        optional(cfg.defenseclawUrl),
      ]);
      const model = lem.body?.model_loaded;
      last = {
        lemonade_up: lem.up ? 1 : 0,
        lemonade_ms: lem.ms,
        lemonade_model: lem.up && typeof model === "string" && model ? model.slice(0, 256) : null,
        router_up: router ? (router.up ? 1 : 0) : null,
        router_ms: router ? router.ms : null,
        defenseclaw_up: dc ? (dc.up ? 1 : 0) : null,
        defenseclaw_ms: dc ? dc.ms : null,
      };
      return last;
    },
  };
}
