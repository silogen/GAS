// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Production profile: missing controls refuse, they do not fall back.
// Dev/test keep today's replay, keyword, and host-AXIS paths.

import { createRequire } from "node:module";
import { existsSync, readFileSync } from "node:fs";

import { authorityConfigured, authorityDigest, loadAuthority } from "./authority_manifest.js";
import { defaultCatalogPath, loadCatalogFile } from "./catalog.js";
import { crossCheckEnabled, llmSelectorConfig } from "./llm_selector.js";
import { digestFile, productionAbortIfDigestMismatch } from "./policy_digest.js";

const require = createRequire(import.meta.url);

export function isProduction(env = process.env) {
  return String(env.GAS_PROFILE || "").trim() === "production";
}

function flag(env, key) {
  const v = env?.[key];
  return v === "1" || v === "true";
}

function liveJev(env) {
  return flag(env, "JEV_LIVE") || flag(env, "AXIS_JEV_LIVE");
}

export function layaResolvable() {
  try {
    require.resolve("@receptron/laya");
    return true;
  } catch {
    return false;
  }
}

export function catalogPinPath(catalogPath) {
  return String(catalogPath || "").replace(/\.json$/i, ".digest");
}

/** With an authority manifest configured, the catalog must have the digest it
 *  names. Without one, a sibling .digest that exists must match, and
 *  production requires it. */
export function verifyCatalogPin(catalogPath, { required = false, env = process.env } = {}) {
  const actual = existsSync(catalogPath) ? digestFile(catalogPath) : "";
  const signed = authorityDigest("catalog", env);
  if (signed === null) return { abort: true, match: false, reason: "authority_refused", actual, expected: "" };
  let expected = signed ?? "";
  if (signed === undefined) {
    const pinPath = catalogPinPath(catalogPath);
    if (existsSync(pinPath)) {
      const text = readFileSync(pinPath, "utf8");
      const m = text.match(/sha256:[0-9a-f]{64}/i);
      expected = m ? m[0].toLowerCase() : "";
    }
  }
  return productionAbortIfDigestMismatch({
    actualDigest: actual,
    expectedDigest: expected,
    required: required || signed !== undefined || Boolean(expected),
  });
}

/** This process's one copy of the catalog, read and pin-checked once at start:
 *  the broker mints from it, the gateway proposes from it, and the effect
 *  services (`path`, their own setting) take their destinations from it.
 *  Production refuses a load or pin failure. Dev logs it and keeps what loaded
 *  (null when nothing did), unless an authority manifest is configured: a
 *  catalog it refuses is not used. */
export function loadPinnedCatalog(env = process.env, { log = () => {}, path = null } = {}) {
  const catalogPath = String(path || env.AXIS_CATALOG || "").trim() || defaultCatalogPath();
  try {
    const catalog = loadCatalogFile(catalogPath);
    const pin = verifyCatalogPin(catalogPath, { required: isProduction(env), env });
    if (pin.abort) {
      const msg = `catalog pin ${pin.reason} actual=${pin.actual} expected=${pin.expected || "empty"}`;
      if (isProduction(env)) throw new Error(msg);
      log(msg);
      if (authorityConfigured(env)) return null;
    }
    return catalog;
  } catch (e) {
    if (isProduction(env)) throw e;
    log("catalog load failed:", e.message || e);
    return null;
  }
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

/** The prompt must stay on-box, the model must be the one that was measured, and LAYA must be there to cross-check. */
function llmSelectorReasons(env) {
  const reasons = [];
  if (!String(env.AXIS_SELECTOR_MODEL || "").trim()) reasons.push("llm selector needs AXIS_SELECTOR_MODEL");
  const host = loopbackHost(llmSelectorConfig(env).baseUrl);
  if (!LOOPBACK_HOSTS.has(host)) reasons.push(`llm selector URL must be loopback; got ${host || "invalid"}`);
  if (!crossCheckEnabled(env)) reasons.push("AXIS_SELECTOR_CROSSCHECK=off");
  else if (!layaResolvable()) reasons.push("llm cross-check needs @receptron/laya");
  return reasons;
}

function loopbackHost(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

/** Every turn's prompt is inspected by DefenseClaw on this box before admit. */
function consultReasons(env) {
  const reasons = [];
  if (String(env.DEFENSECLAW_CONSULT || "").trim() !== "enforce") {
    reasons.push("DEFENSECLAW_CONSULT must be enforce");
    return reasons;
  }
  const host = loopbackHost(String(env.DEFENSECLAW_URL || "http://127.0.0.1:18970"));
  if (!LOOPBACK_HOSTS.has(host)) reasons.push(`DEFENSECLAW_URL must be loopback; got ${host || "invalid"}`);
  const tokenFile = String(env.DEFENSECLAW_TOKEN_FILE || "").trim();
  if (!tokenFile || !existsSync(tokenFile)) reasons.push("DEFENSECLAW_TOKEN_FILE missing");
  return reasons;
}

/**
 * @returns {{ ok: boolean, reasons: string[], selector: string }}
 */
export function productionGuard(env = process.env) {
  if (!isProduction(env)) {
    return { ok: true, reasons: [], selector: String(env.LEMON_CLASSIFY_MODE || "").trim() || "dev" };
  }
  const reasons = [];
  if (env.LEMON_CLASSIFY === "off") reasons.push("LEMON_CLASSIFY=off");

  const mode = String(env.LEMON_CLASSIFY_MODE || "llm").trim() || "llm";
  if (mode === "keyword") reasons.push("keyword selector");
  if (String(env.AXIS_JEV_REPLAY || "").trim()) reasons.push("AXIS_JEV_REPLAY");
  if (String(env.AXIS_CONSULT_REPLAY || "").trim()) reasons.push("AXIS_CONSULT_REPLAY");
  if (String(env.GATEWAY_APPROVER || "").trim()) reasons.push("GATEWAY_APPROVER self-approval");
  if (String(env.GAS_POLICY_AUTHORITY || "").trim() === "none") reasons.push("GAS_POLICY_AUTHORITY=none");
  if (String(env.GAS_INGRESS || "").trim() === "off") reasons.push("GAS_INGRESS=off");
  if (String(env.GAS_LEASE_LIMITS || "").trim() === "off") reasons.push("GAS_LEASE_LIMITS=off");

  const live = liveJev(env);
  if (mode === "laya") {
    if (!layaResolvable()) reasons.push("@receptron/laya not installed");
  } else if (mode === "llm") {
    reasons.push(...llmSelectorReasons(env));
  } else if (mode !== "keyword" && !(live && (mode === "" || mode === "jev"))) {
    reasons.push(`selector must be laya or llm (or JEV_LIVE=1); got ${mode || "unset"}`);
  }

  if (!String(env.SANDBOX_SOCKET || "").trim()) {
    reasons.push("SANDBOX_SOCKET unset");
  }
  // The ledger belongs to the broker process; a gateway that opens it itself
  // can write its own authority.
  if (!String(env.GAS_BROKER_SOCKET || "").trim()) {
    reasons.push("GAS_BROKER_SOCKET unset");
  }
  reasons.push(...consultReasons(env));

  // The catalog and policies are trusted only as a signed authority manifest
  // names them (shared/authority_manifest.js).
  if (!authorityConfigured(env)) {
    reasons.push("GAS_AUTHORITY_MANIFEST unset");
  } else {
    const authority = loadAuthority(env);
    if (!authority.ok) reasons.push(`authority manifest ${authority.reason}`);
  }
  const catalogPath = String(env.AXIS_CATALOG || "").trim() || defaultCatalogPath();
  const pin = verifyCatalogPin(catalogPath, { required: true, env });
  if (pin.abort) reasons.push(`catalog pin ${pin.reason}`);

  return { ok: reasons.length === 0, reasons, selector: mode };
}

/**
 * Windows has no host AXIS, so every command must run in the session sandbox:
 * without SANDBOX_SOCKET a gateway would admit commands it cannot confine.
 * @returns {{ ok: boolean, reasons: string[] }}
 */
export function platformGuard(env = process.env, platform = process.platform) {
  const reasons = [];
  if (platform === "win32" && !String(env.SANDBOX_SOCKET || "").trim()) {
    reasons.push("Windows has no host AXIS; set SANDBOX_SOCKET to the session sandbox helper's pipe");
  }
  return { ok: reasons.length === 0, reasons };
}

export function assertPlatformReady(env = process.env, platform = process.platform) {
  const g = platformGuard(env, platform);
  if (g.ok) return g;
  throw new Error(`refused to start: ${g.reasons.join("; ")}`);
}

export function assertProductionReady(env = process.env) {
  const g = productionGuard(env);
  if (g.ok) return g;
  throw new Error(`GAS_PROFILE=production refused: ${g.reasons.join("; ")}`);
}
