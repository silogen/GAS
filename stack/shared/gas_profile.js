// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Production profile: missing controls refuse, they do not fall back.
// Dev/test keep today's replay, keyword, and host-AXIS paths.

import { createRequire } from "node:module";
import { existsSync, readFileSync } from "node:fs";

import { authorityConfigured, authorityDigest, loadAuthority } from "./authority_manifest.js";
import { DEFAULT_ENGINES, policyEngines } from "./admission/factory.js";
import { catalogSchemaVersion, defaultCatalogPath, incomparableRows, loadCatalogFile } from "./catalog.js";
import { LAYOUT, layoutMode } from "./gas_layout.js";
import { crossCheckEnabled, llmSelectorConfig } from "./llm_selector.js";
import { productionOutsideReasons } from "./outside_containment.js";
import { productionPersonReasons } from "./person_auth.js";
import { digestFile, productionAbortIfDigestMismatch } from "./policy_digest.js";
import { axisMode, gasProfile } from "./profile_env.js";
import { selectorUid } from "./selector_owner.js";

export { axisMode, gasProfile };

/** Only the Linux Firecracker execution path implements the alternative modes.
 *  This validates the request; the helper and runner must independently attest it. */
export function executionMode(env = process.env, platform = process.platform) {
  const mode = axisMode(env);
  if (mode === "per_call") return mode;
  const refuse = (why) => { throw new Error(`GAS_EXPERIMENTAL_AXIS_MODE=${mode} ${why}`); };
  if (gasProfile(env) !== "dev" || platform !== "linux" || env.SANDBOX_PROFILE !== "high_assurance"
      || !String(env.SANDBOX_SOCKET || "").trim() || !String(env.GAS_BROKER_SOCKET || "").trim()) {
    refuse("requires dev, high_assurance Firecracker, SANDBOX_SOCKET and GAS_BROKER_SOCKET");
  }
  if (!["", "on"].includes(String(env.GAS_LEASE_LIMITS ?? "").trim())) refuse("requires lease limits");
  for (const key of ["AXIS_WRAP_AGENT", "AXIS_WRAP_REQUIRED", "GAS_NATIVE_FILE_TOOLS", "GAS_SERVICE_PORTS"]) {
    if (!["", "0", "off", "false", "no"].includes(String(env[key] ?? "").trim())) refuse(`does not support ${key}`);
  }
  return mode;
}

function experimentReasons(env, check) {
  if (!Object.hasOwn(env, "GAS_EXPERIMENTAL_AXIS_MODE")) return [];
  try {
    check(env);
    return [];
  } catch (e) {
    return [e.message];
  }
}

const require = createRequire(import.meta.url);

/** Throws on a GAS_PROFILE that is neither production nor dev (profile_env.js). */
export function isProduction(env = process.env) {
  return gasProfile(env) === "production";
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

/** The catalog file this process reads: `path`, else AXIS_CATALOG, else the shipped one. */
export function catalogPathFromEnv(env = process.env, path = null) {
  return String(path || env.AXIS_CATALOG || "").trim() || defaultCatalogPath();
}

/** This process's one copy of the catalog, read and pin-checked once at start:
 *  the broker mints from it, the gateway proposes from it, and the effect
 *  services (`path`, their own setting) take their destinations from it.
 *  Production refuses a load or pin failure. Dev logs it and keeps what loaded
 *  (null when nothing did), unless an authority manifest is configured: a
 *  catalog it refuses is not used. */
export function loadPinnedCatalog(env = process.env, { log = () => {}, path = null } = {}) {
  const catalogPath = catalogPathFromEnv(env, path);
  try {
    const catalog = loadCatalogFile(catalogPath);
    const authority = authorityConfigured(env) ? loadAuthority(env) : null;
    if (authority?.ok && authority.schema_version < catalogSchemaVersion(catalog)) {
      // A process from before the catalog's version accepts this manifest, and would drop or ignore what it does not know.
      const msg = `catalog schema_version ${catalogSchemaVersion(catalog)} needs an authority manifest at schema_version ${catalogSchemaVersion(catalog)}, not ${authority.schema_version}`;
      if (isProduction(env)) throw new Error(msg);
      log(msg);
      return null;
    }
    const pin = verifyCatalogPin(catalogPath, { required: isProduction(env), env });
    if (pin.abort) {
      const msg = `catalog pin ${pin.reason} actual=${pin.actual} expected=${pin.expected || "empty"}`;
      if (isProduction(env)) throw new Error(msg);
      log(msg);
      if (authorityConfigured(env)) return null;
    }
    const pairs = incomparableRows(catalog);
    if (pairs.length) {
      log(`catalog rows the routing order cannot compare (a call with no row named between two of them, in one turn, must name one): ${pairs.map(([a, b]) => `${a} and ${b}`).join("; ")}`);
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
  const { baseUrl } = llmSelectorConfig(env);
  const host = loopbackHost(baseUrl);
  if (!LOOPBACK_HOSTS.has(host)) reasons.push(`llm selector URL must be loopback; got ${host || "invalid"}`);
  else if (new URL(baseUrl).protocol !== "http:") reasons.push("llm selector URL must use http for the owner check");
  // Loopback is not who answers: the selector is asked only while its port is this uid's.
  const needUid = "llm selector needs AXIS_SELECTOR_UID, the uid of the account serving its port";
  try {
    if (selectorUid(env) === null) reasons.push(needUid);
  } catch {
    reasons.push(needUid);
  }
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

/** The ledger is checkpointed with the TPM key and witnessed off the desk. */
function ledgerReasons(env) {
  const reasons = [];
  if (String(env.LEDGER_CHECKPOINTS || "").trim() === "off") reasons.push("LEDGER_CHECKPOINTS=off");
  const signer = String(env.LEDGER_SIGNER || "").trim();
  if (signer !== "tpm") {
    reasons.push(`LEDGER_SIGNER must be tpm; got ${signer || "unset"}`);
  } else {
    if (!existsSync(String(env.LEDGER_TPM_AUTH_FILE || ""))) reasons.push("LEDGER_TPM_AUTH_FILE missing");
    if (!existsSync(String(env.LEDGER_TPM_PUBKEY_FILE || ""))) reasons.push("LEDGER_TPM_PUBKEY_FILE missing");
  }
  if (!/^https?:\/\/.+/.test(String(env.LEDGER_WITNESS_URL || "").trim())) reasons.push("LEDGER_WITNESS_URL unset");
  if (!existsSync(String(env.LEDGER_WITNESS_PUBKEY_FILE || ""))) reasons.push("LEDGER_WITNESS_PUBKEY_FILE missing");
  return reasons;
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

/** The turn classifier `env` names in GAS_SELECTOR; "" when it is unset.
 *  Its old name, LEMON_CLASSIFY_MODE, is refused at start (RENAMED_SETTINGS). */
export function selectorSetting(env = process.env) {
  return String(env.GAS_SELECTOR || "").trim();
}

/**
 * @returns {{ ok: boolean, reasons: string[], selector: string }}
 */
export function productionGuard(env = process.env) {
  const experiment = experimentReasons(env, executionMode);
  if (experiment.length) return { ok: false, reasons: experiment, selector: selectorSetting(env) };
  if (!isProduction(env)) {
    return { ok: true, reasons: [], selector: selectorSetting(env) || "dev" };
  }
  const reasons = [];
  const mode = selectorSetting(env) || "llm";
  if (mode === "keyword") reasons.push("keyword selector");
  if (String(env.AXIS_JEV_REPLAY || "").trim()) reasons.push("AXIS_JEV_REPLAY");
  if (String(env.AXIS_CONSULT_REPLAY || "").trim()) reasons.push("AXIS_CONSULT_REPLAY");
  if (String(env.GATEWAY_APPROVER || "").trim()) reasons.push("GATEWAY_APPROVER self-approval");
  const engines = policyEngines(env).names;
  if (!DEFAULT_ENGINES.every((n) => engines.includes(n))) {
    const named = String(env.GAS_POLICY_ENGINES ?? "").trim() || "none";
    reasons.push(`GAS_POLICY_ENGINES=${named} (production needs ${DEFAULT_ENGINES.join(",")})`);
  }
  if (String(env.GAS_INGRESS || "").trim() === "off") reasons.push("GAS_INGRESS=off");
  if (String(env.GAS_LEASE_LIMITS || "").trim() === "off") reasons.push("GAS_LEASE_LIMITS=off");
  if (String(env.GAS_WORK_TAINT || "").trim() === "off") reasons.push("GAS_WORK_TAINT=off");
  if (String(env.GATEWAY_MODEL_AUTH || "").trim() === "off") reasons.push("GATEWAY_MODEL_AUTH=off");
  if (layoutMode(env) !== LAYOUT.system) reasons.push(`GAS_LAYOUT=${String(env.GAS_LAYOUT).trim()} (production runs the installed services)`);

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
  // Every stdio server runs contained (shared/outside_containment.js).
  reasons.push(...productionOutsideReasons(env));
  // A person server's token is the kernel-named user's (shared/person_auth.js).
  reasons.push(...productionPersonReasons(env));

  // The catalog and policies are trusted only as a signed authority manifest
  // names them (shared/authority_manifest.js).
  if (!authorityConfigured(env)) {
    reasons.push("GAS_AUTHORITY_MANIFEST unset");
  } else {
    const authority = loadAuthority(env);
    if (!authority.ok) reasons.push(`authority manifest ${authority.reason}`);
  }
  const pin = verifyCatalogPin(catalogPathFromEnv(env), { required: true, env });
  if (pin.abort) reasons.push(`catalog pin ${pin.reason}`);

  return { ok: reasons.length === 0, reasons, selector: mode };
}

// Settings GAS no longer reads. Every user turn is classified, so a session
// that names one is refused rather than run without what it asked for.
const REMOVED_SETTINGS = {
  LEMON_CLASSIFY: "every user turn is classified (GAS_SELECTOR picks the classifier)",
  AXIS_TASK: "a session's authority comes from its classified turns, not a launch task",
  AXIS_SELECTOR: "GAS_SELECTOR picks the classifier",
  AXIS_SUBAGENT_TASK: "a sub-session classifies each of its own turns",
  LAYA: "set GAS_SELECTOR=laya to select LAYA",
  AXIS_SELECTOR_CROSSCHECK: "the llm selector cross-checks wider auto-mints in production only; it is not switchable",
};

export function removedSettingKeys() {
  return Object.keys(REMOVED_SETTINGS);
}

// Settings GAS reads under another name. The old name is refused rather than
// read, so no session runs on a value its operator meant for the other.
export const RENAMED_SETTINGS = {
  LEMON_CLASSIFY_MODE: "GAS_SELECTOR",
};

/** @returns {string[]} one reason per removed or renamed setting `env` still sets. */
export function removedSettingsReasons(env = process.env) {
  const set = (key) => String(env[key] ?? "").trim() !== "";
  return [
    ...Object.entries(REMOVED_SETTINGS)
      .filter(([key]) => set(key))
      .map(([key, why]) => `${key} was removed: ${why}; unset it`),
    ...Object.entries(RENAMED_SETTINGS)
      .filter(([key]) => set(key))
      .map(([key, now]) => set(now)
        ? `${key} was renamed ${now}: ${now} is already set; unset ${key}`
        : `${key} was renamed ${now}: set ${now}=${String(env[key]).trim()} instead; unset it`),
  ];
}

export function assertNoRemovedSettings(env = process.env) {
  const reasons = removedSettingsReasons(env);
  if (reasons.length) throw new Error(`refused to start: ${reasons.join("; ")}`);
}

/**
 * Windows has no host AXIS, so every command must run in the session sandbox:
 * without SANDBOX_SOCKET a gateway would admit commands it cannot confine.
 * @returns {{ ok: boolean, reasons: string[] }}
 */
export function platformGuard(env = process.env, platform = process.platform) {
  const reasons = experimentReasons(env, () => executionMode(env, platform));
  if (platform === "win32" && !String(env.SANDBOX_SOCKET || "").trim()) {
    reasons.push("Windows has no host AXIS; set SANDBOX_SOCKET to the session sandbox helper's pipe");
  }
  return { ok: reasons.length === 0, reasons };
}

/**
 * The inference plane files its rows under LLM_SESSION, else AXIS_SESSION,
 * else an id of its own; only an id the tool plane shares correlates the two
 * planes' rows and turns. Production requires AXIS_SESSION, and an
 * LLM_SESSION, when set, equal to it. The unified gateway sets both itself.
 * @returns {string[]}
 */
export function sessionSeamReasons(env = process.env) {
  if (!isProduction(env)) return [];
  const axis = String(env.AXIS_SESSION || "").trim();
  const llm = String(env.LLM_SESSION || "").trim();
  if (!axis) return ["AXIS_SESSION unset: the inference plane would file its rows under a session of its own"];
  if (llm && llm !== axis) return ["LLM_SESSION differs from AXIS_SESSION: the two planes' rows would not correlate"];
  return [];
}

export function assertSessionSeam(env = process.env) {
  const reasons = sessionSeamReasons(env);
  if (reasons.length) throw new Error(`GAS_PROFILE=production refused: ${reasons.join("; ")}`);
}

export function assertPlatformReady(env = process.env, platform = process.platform) {
  const g = platformGuard(env, platform);
  if (g.ok) return g;
  throw new Error(`refused to start: ${g.reasons.join("; ")}`);
}

export function assertProductionReady(env = process.env) {
  const g = productionGuard(env);
  if (g.ok) return g;
  if (Object.hasOwn(env, "GAS_EXPERIMENTAL_AXIS_MODE")) throw new Error(`refused to start: ${g.reasons.join("; ")}`);
  throw new Error(`GAS_PROFILE=production refused: ${g.reasons.join("; ")}`);
}

/**
 * The broker is the ledger's only writer, so the ledger's checkpoints and
 * witness are its production requirements, not the gateway's.
 * @returns {{ ok: boolean, reasons: string[] }}
 */
export function brokerProductionGuard(env = process.env) {
  const experiment = experimentReasons(env, axisMode);
  if (experiment.length) return { ok: false, reasons: experiment };
  if (!isProduction(env)) return { ok: true, reasons: [] };
  const reasons = ledgerReasons(env);
  if (layoutMode(env) !== LAYOUT.system) reasons.push(`GAS_LAYOUT=${String(env.GAS_LAYOUT).trim()} (production runs the installed services)`);
  return { ok: reasons.length === 0, reasons };
}
