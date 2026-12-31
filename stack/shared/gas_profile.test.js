// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFile, mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  assertPlatformReady,
  assertProductionReady,
  assertSessionSeam,
  brokerProductionGuard,
  gasProfile,
  isProduction,
  loadPinnedCatalog,
  platformGuard,
  productionGuard,
  removedSettingsReasons,
  selectorSetting,
  sessionSeamReasons,
  verifyCatalogPin,
} from "./gas_profile.js";
import { digestFile } from "./policy_digest.js";
import { defaultCatalogPath } from "./catalog.js";

const experiment = {
  GAS_PROFILE: "dev", GAS_LAYOUT: "user", SANDBOX_PROFILE: "high_assurance",
  SANDBOX_SOCKET: "/sandbox.sock", GAS_BROKER_SOCKET: "/broker.sock",
};

test("AXIS experiment accepts exactly three values and defaults only on absence", async () => {
  const { axisMode } = await import("./gas_profile.js");
  assert.equal(typeof axisMode, "function");
  assert.equal(axisMode({}), "per_call");
  for (const mode of ["per_call", "per_lease", "none"]) {
    const env = { ...experiment, GAS_EXPERIMENTAL_AXIS_MODE: mode };
    assert.equal(axisMode(env), mode);
    if (process.platform === "linux") assertProductionReady(env);
  }
  for (const mode of ["", "per-call", "NONE", " none", "none ", "per_lease\n", undefined]) {
    assert.throws(() => gasProfile({ ...experiment, GAS_EXPERIMENTAL_AXIS_MODE: mode }), /GAS_EXPERIMENTAL_AXIS_MODE/);
  }
});

test("AXIS experiment refuses every explicit value on production and installed dev profiles", () => {
  for (const mode of ["per_call", "per_lease", "none", "unknown", ""]) {
    for (const change of [{ GAS_PROFILE: "production" }, { GAS_LAYOUT: "system" }, { GAS_LAYOUT: undefined }]) {
      const env = { ...experiment, ...change, GAS_EXPERIMENTAL_AXIS_MODE: mode };
      for (const guard of [productionGuard, brokerProductionGuard]) {
        const result = guard(env);
        assert.equal(result.ok, false);
        assert.match(result.reasons.join("; "), /GAS_EXPERIMENTAL_AXIS_MODE/);
      }
      assert.throws(() => gasProfile(env), /GAS_EXPERIMENTAL_AXIS_MODE/);
    }
  }
});

test("AXIS experiment disallows a weaker execution path, missing receipts or disabled limits", () => {
  for (const mode of ["per_lease", "none"]) {
    const env = { ...experiment, GAS_EXPERIMENTAL_AXIS_MODE: mode };
    for (const change of [
      { SANDBOX_SOCKET: " " }, { GAS_BROKER_SOCKET: "" }, { SANDBOX_PROFILE: "standard" },
      { SANDBOX_PROFILE: "high" }, { GAS_LEASE_LIMITS: "off" }, { AXIS_WRAP_AGENT: "1" },
      { GAS_LEASE_LIMITS: "typo" }, { GAS_NATIVE_FILE_TOOLS: "staged" }, { GAS_SERVICE_PORTS: "8000" },
      { GAS_MCP_LAUNCHER_SOCKET: "/run/gas-mcp/launcher.sock" },
    ]) assert.throws(() => assertProductionReady({ ...env, ...change }), /GAS_EXPERIMENTAL_AXIS_MODE/, JSON.stringify(change));
    assert.throws(() => assertPlatformReady(env, "win32"), /Firecracker/);
  }
});

test("Windows refuses to start without a session sandbox; Linux does not need one", () => {
  const g = platformGuard({}, "win32");
  assert.equal(g.ok, false);
  assert.match(g.reasons[0], /no host AXIS.*SANDBOX_SOCKET/);
  assert.throws(() => assertPlatformReady({ SANDBOX_SOCKET: " " }, "win32"), /refused to start/);
  assert.doesNotThrow(() => assertPlatformReady({ SANDBOX_SOCKET: "\\\\.\\pipe\\gas-sandbox" }, "win32"));
  assert.equal(platformGuard({}, "linux").ok, true);
});

test("production needs one session id for both planes: AXIS_SESSION, and LLM_SESSION unset or equal", () => {
  const prod = { GAS_PROFILE: "production" };
  assert.deepEqual(sessionSeamReasons({ ...prod, AXIS_SESSION: "s1" }), []);
  assert.deepEqual(sessionSeamReasons({ ...prod, AXIS_SESSION: "s1", LLM_SESSION: "s1" }), []);
  assert.match(sessionSeamReasons({ ...prod, AXIS_SESSION: "s1", LLM_SESSION: "lp-other" })[0], /LLM_SESSION differs from AXIS_SESSION/);
  assert.match(sessionSeamReasons(prod)[0], /AXIS_SESSION unset/);
  assert.throws(() => assertSessionSeam({ ...prod, AXIS_SESSION: "s1", LLM_SESSION: "lp-other" }), /GAS_PROFILE=production refused/);
  assert.deepEqual(sessionSeamReasons({ LLM_SESSION: "lp-other" }), [], "dev keeps the per-plane override");
});

test("dev profile is a no-op", () => {
  assert.equal(isProduction({}), false);
  assert.equal(productionGuard({}).ok, true);
  assert.doesNotThrow(() => assertProductionReady({}));
});

test("GAS_PROFILE is production or dev; unset is dev and any other value refuses", () => {
  assert.equal(gasProfile({}), "dev");
  assert.equal(gasProfile({ GAS_PROFILE: "" }), "dev");
  assert.equal(gasProfile({ GAS_PROFILE: "dev" }), "dev");
  assert.equal(gasProfile({ GAS_PROFILE: "production" }), "production");
  assert.equal(gasProfile({ GAS_PROFILE: " production\n" }), "production");
  assert.equal(isProduction({ GAS_PROFILE: "dev" }), false);
  for (const v of ["Production", "PRODUCTION", "prod", "prodution", "development", "test", "1"]) {
    assert.throws(() => gasProfile({ GAS_PROFILE: v }), /is not a profile/, v);
    assert.throws(() => isProduction({ GAS_PROFILE: v }), /is not a profile/, v);
    assert.throws(() => productionGuard({ GAS_PROFILE: v }), /is not a profile/, v);
    assert.throws(() => assertProductionReady({ GAS_PROFILE: v }), /is not a profile/, v);
    assert.throws(() => brokerProductionGuard({ GAS_PROFILE: v }), /is not a profile/, v);
    assert.throws(() => sessionSeamReasons({ GAS_PROFILE: v }), /is not a profile/, v);
  }
});

test("production refuses replay, keyword, self-approval, no policy check, ingress off, work taint off, model auth off, missing sandbox or broker", () => {
  const g = productionGuard({
    GAS_PROFILE: "production",
    GATEWAY_MODEL_AUTH: "off",
    GAS_SELECTOR: "keyword",
    AXIS_JEV_REPLAY: "/tmp/jev.replay.json",
    AXIS_CONSULT_REPLAY: "/tmp/consult.json",
    GATEWAY_APPROVER: "ops",
    GAS_POLICY_ENGINES: "none",
    GAS_INGRESS: "off",
    GAS_LEASE_LIMITS: "off",
    GAS_WORK_TAINT: "off",
  });
  assert.equal(g.ok, false);
  assert.ok(g.reasons.includes("keyword selector"));
  assert.ok(g.reasons.includes("AXIS_JEV_REPLAY"));
  assert.ok(g.reasons.includes("AXIS_CONSULT_REPLAY"));
  assert.ok(g.reasons.includes("GATEWAY_APPROVER self-approval"));
  assert.ok(g.reasons.includes("GAS_POLICY_ENGINES=none (production needs defenseclaw,amd)"));
  assert.ok(g.reasons.includes("GAS_INGRESS=off"));
  assert.ok(g.reasons.includes("GAS_LEASE_LIMITS=off"));
  assert.ok(g.reasons.includes("GAS_WORK_TAINT=off"));
  assert.ok(g.reasons.includes("GATEWAY_MODEL_AUTH=off"));
  assert.ok(g.reasons.includes("SANDBOX_SOCKET unset"));
  assert.ok(g.reasons.includes("GAS_BROKER_SOCKET unset"));
});

test("the selector is GAS_SELECTOR; its old name LEMON_CLASSIFY_MODE is not read", () => {
  assert.equal(selectorSetting({}), "");
  assert.equal(selectorSetting({ GAS_SELECTOR: " keyword " }), "keyword");
  assert.equal(selectorSetting({ LEMON_CLASSIFY_MODE: "keyword" }), "");
  assert.equal(selectorSetting({ GAS_SELECTOR: " ", LEMON_CLASSIFY_MODE: "keyword" }), "", "blank is unset");
  assert.equal(productionGuard({ GAS_SELECTOR: "laya" }).selector, "laya");
  assert.ok(productionGuard({ GAS_PROFILE: "production", GAS_SELECTOR: "keyword" }).reasons.includes("keyword selector"));
});

test("production needs both policy engines, however the setting lists them", () => {
  const reasons = (engines) =>
    productionGuard({ GAS_PROFILE: "production", ...(engines === undefined ? {} : { GAS_POLICY_ENGINES: engines }) })
      .reasons.filter((r) => r.startsWith("GAS_POLICY_ENGINES"));
  assert.deepEqual(reasons(undefined), [], "the default names both");
  assert.deepEqual(reasons("amd, defenseclaw"), []);
  assert.deepEqual(reasons("defenseclaw"), ["GAS_POLICY_ENGINES=defenseclaw (production needs defenseclaw,amd)"]);
  assert.deepEqual(reasons("amd"), ["GAS_POLICY_ENGINES=amd (production needs defenseclaw,amd)"]);
  assert.deepEqual(reasons("cisco"), ["GAS_POLICY_ENGINES=cisco (production needs defenseclaw,amd)"]);
});

const CONSULT = { DEFENSECLAW_CONSULT: "enforce", DEFENSECLAW_TOKEN_FILE: fileURLToPath(import.meta.url) };
const LEDGER = {
  LEDGER_SIGNER: "tpm",
  LEDGER_TPM_AUTH_FILE: fileURLToPath(import.meta.url),
  LEDGER_TPM_PUBKEY_FILE: fileURLToPath(import.meta.url),
  LEDGER_WITNESS_URL: "https://witness.example:13470",
  LEDGER_WITNESS_PUBKEY_FILE: fileURLToPath(import.meta.url),
};

test("the broker needs TPM-signed checkpoints and a witness in production; the gateway, which never opens the ledger, does not", () => {
  const base = { GAS_PROFILE: "production" };
  assert.equal(brokerProductionGuard({}).ok, true);
  const none = brokerProductionGuard(base);
  assert.ok(none.reasons.includes("LEDGER_SIGNER must be tpm; got unset"));
  assert.ok(none.reasons.includes("LEDGER_WITNESS_URL unset"));
  const soft = brokerProductionGuard({ ...base, ...LEDGER, LEDGER_SIGNER: "software" });
  assert.ok(soft.reasons.includes("LEDGER_SIGNER must be tpm; got software"));
  const noAuth = brokerProductionGuard({ ...base, ...LEDGER, LEDGER_TPM_AUTH_FILE: "/nonexistent/auth" });
  assert.ok(noAuth.reasons.includes("LEDGER_TPM_AUTH_FILE missing"));
  const off = brokerProductionGuard({ ...base, ...LEDGER, LEDGER_CHECKPOINTS: "off" });
  assert.ok(off.reasons.includes("LEDGER_CHECKPOINTS=off"));
  const unpinned = brokerProductionGuard({ ...base, ...LEDGER, LEDGER_WITNESS_PUBKEY_FILE: "" });
  assert.deepEqual(unpinned.reasons, ["LEDGER_WITNESS_PUBKEY_FILE missing"]);
  assert.equal(brokerProductionGuard({ ...base, ...LEDGER }).ok, true);
  const user = brokerProductionGuard({ ...base, ...LEDGER, GAS_LAYOUT: "user" });
  assert.ok(user.reasons.includes("GAS_LAYOUT=user (production runs the installed services)"));
  const gateway = productionGuard({ ...base, SANDBOX_SOCKET: "/run/s.sock", AXIS_SELECTOR_MODEL: "m", ...CONSULT });
  assert.equal(gateway.reasons.some((r) => r.startsWith("LEDGER")), false);
});

test("production requires the DefenseClaw consult in enforce mode, on loopback, with a token file", () => {
  const base = { GAS_PROFILE: "production", SANDBOX_SOCKET: "/run/s.sock", AXIS_SELECTOR_MODEL: "m" };
  assert.ok(productionGuard(base).reasons.includes("DEFENSECLAW_CONSULT must be enforce"));
  const remote = productionGuard({ ...base, ...CONSULT, DEFENSECLAW_URL: "https://dc.example.com" });
  assert.ok(remote.reasons.includes("DEFENSECLAW_URL must be loopback; got dc.example.com"));
  const noToken = productionGuard({ ...base, ...CONSULT, DEFENSECLAW_TOKEN_FILE: "/nonexistent/token" });
  assert.ok(noToken.reasons.includes("DEFENSECLAW_TOKEN_FILE missing"));
  const ok = productionGuard({ ...base, ...CONSULT });
  assert.equal(ok.reasons.some((r) => r.startsWith("DEFENSECLAW")), false);
});

test("production allows llm only with a pinned model, a loopback URL and its port's owner; it needs no LAYA", () => {
  const base = {
    GAS_PROFILE: "production",
    GAS_SELECTOR: "llm",
    SANDBOX_SOCKET: "/run/s.sock",
    GAS_BROKER_SOCKET: "/run/gas-broker/gateway.sock",
    AXIS_SELECTOR_UID: "999",
    ...CONSULT,
  };
  const ok = productionGuard({ ...base, AXIS_SELECTOR_MODEL: "Qwen3-Coder-30B-A3B-Instruct-Q4_K_M" });
  assert.deepEqual(ok.reasons, ["GAS_AUTHORITY_MANIFEST unset"]);
  assert.equal(ok.selector, "llm");

  // A setting that asked for the cross-check is refused, in either profile, not ignored.
  for (const value of ["off", "on"]) {
    assert.match(removedSettingsReasons({ AXIS_SELECTOR_CROSSCHECK: value })[0], /AXIS_SELECTOR_CROSSCHECK.*no longer cross-checks/);
  }

  const unpinned = productionGuard(base);
  assert.ok(unpinned.reasons.includes("llm selector needs AXIS_SELECTOR_MODEL"));

  const remote = productionGuard({ ...base, AXIS_SELECTOR_MODEL: "m", AXIS_SELECTOR_URL: "https://llm.example.com" });
  assert.ok(remote.reasons.includes("llm selector URL must be loopback; got llm.example.com"));

  const https = productionGuard({ ...base, AXIS_SELECTOR_MODEL: "m", AXIS_SELECTOR_URL: "https://localhost:9000" });
  assert.ok(https.reasons.includes("llm selector URL must use http for the owner check"));

  const OWNER = "llm selector needs AXIS_SELECTOR_UID, the uid of the account serving its port";
  for (const uid of [undefined, "", "lemonade", "-1", "4294967295", "9007199254740993"]) {
    const unowned = productionGuard({ ...base, AXIS_SELECTOR_MODEL: "m", AXIS_SELECTOR_UID: uid });
    assert.ok(unowned.reasons.includes(OWNER), `AXIS_SELECTOR_UID=${uid}`);
  }
  assert.equal(productionGuard({ ...base, AXIS_SELECTOR_MODEL: "m", AXIS_SELECTOR_UID: "0" }).reasons.includes(OWNER), false);
  assert.equal(productionGuard({ GAS_PROFILE: "dev", GAS_SELECTOR: "llm" }).ok, true, "dev asks without the check");
});

test("production defaults to the llm selector and refuses it without a pinned model", () => {
  const g = productionGuard({ GAS_PROFILE: "production", SANDBOX_SOCKET: "/run/s.sock" });
  assert.equal(g.selector, "llm");
  assert.ok(g.reasons.includes("llm selector needs AXIS_SELECTOR_MODEL"));
});

test("catalog pin matches the authored file; mismatch aborts", async () => {
  const path = defaultCatalogPath();
  const pin = verifyCatalogPin(path, { required: true });
  assert.equal(pin.match, true, pin.reason);
  const dir = await mkdtemp(join(tmpdir(), "cat-pin-"));
  try {
    const cat = join(dir, "c.json");
    await writeFile(cat, "{\"rows\":[]}\n");
    await writeFile(join(dir, "c.digest"), "sha256:" + "0".repeat(64) + "\n");
    const bad = verifyCatalogPin(cat, { required: true });
    assert.equal(bad.abort, true);
    assert.equal(bad.reason, "mismatch");
    assert.match(digestFile(cat), /^sha256:[0-9a-f]{64}$/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("loadPinnedCatalog: production refuses a bad pin or file; dev logs and keeps what loaded", async () => {
  const dir = await mkdtemp(join(tmpdir(), "cat-load-"));
  try {
    const cat = join(dir, "c.json");
    await copyFile(defaultCatalogPath(), cat);
    const env = { AXIS_CATALOG: cat };
    const prod = { ...env, GAS_PROFILE: "production" };
    const logs = [];
    const log = (...a) => logs.push(a.join(" "));

    assert.throws(() => loadPinnedCatalog(prod), /catalog pin skipped/);
    assert.equal(loadPinnedCatalog(env, { log }).rows[0].label, "Investigation");
    assert.deepEqual(logs, []);

    await writeFile(join(dir, "c.digest"), `${digestFile(cat)}\n`);
    assert.equal(loadPinnedCatalog(prod).rows[0].label, "Investigation");

    await writeFile(join(dir, "c.digest"), "sha256:" + "0".repeat(64) + "\n");
    assert.throws(() => loadPinnedCatalog(prod), /catalog pin mismatch/);
    assert.equal(loadPinnedCatalog(env, { log }).rows[0].label, "Investigation");
    assert.match(logs.join("\n"), /catalog pin mismatch/);

    await writeFile(cat, "not json");
    assert.throws(() => loadPinnedCatalog(prod));
    assert.equal(loadPinnedCatalog(env, { log }), null);
    assert.match(logs.at(-1), /catalog load failed/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("loadPinnedCatalog: production refuses a pinned catalog with no session block; dev gives it every row", async () => {
  const dir = await mkdtemp(join(tmpdir(), "cat-session-"));
  try {
    const cat = join(dir, "c.json");
    const { session: _, ...bare } = JSON.parse(await readFile(defaultCatalogPath(), "utf8"));
    await writeFile(cat, JSON.stringify(bare));
    await writeFile(join(dir, "c.digest"), `${digestFile(cat)}\n`);
    assert.throws(() => loadPinnedCatalog({ AXIS_CATALOG: cat, GAS_PROFILE: "production" }), /no session block/);
    assert.equal(loadPinnedCatalog({ AXIS_CATALOG: cat }).session, undefined);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("assertProductionReady throws a single refused error", () => {
  assert.throws(
    () => assertProductionReady({ GAS_PROFILE: "production" }),
    /GAS_PROFILE=production refused/,
  );
});

test("production refuses an outside stdio server it cannot contain, or one that says contain: false", () => {
  const base = { GAS_PROFILE: "production", AUDIT_DB: "/srv/gw/audit.db" };
  const servers = (list) => ({ ...base, GAS_MCP_SERVERS: JSON.stringify(list) });
  const qa = { name: "qa", command: "/opt/mcp/qa/bin/node", read: ["/opt/mcp/qa"] };
  assert.ok(productionGuard(servers([{ ...qa, contain: false }])).reasons.some((r) => /qa: contain is false/.test(r)));
  assert.ok(productionGuard(servers([qa])).reasons.some((r) => /qa cannot be contained: .*no launcher/.test(r)));
  const http = productionGuard(servers([{ name: "docs", url: "https://docs.example/mcp" }]));
  assert.ok(!http.reasons.some((r) => r.includes("GAS_MCP_SERVERS")), "an HTTP server runs nothing here");
});

test("production refuses a person server without the session door or the credential proxy", () => {
  const github = { name: "github", url: "https://api.githubcopilot.com/mcp/", auth: "person", oauth: { authorization_server: "https://github.com/login/oauth", scopes: ["repo"] } };
  const env = { GAS_PROFILE: "production", AUDIT_DB: "/srv/gw/audit.db", GAS_MCP_SERVERS: JSON.stringify([github]) };
  const reasons = productionGuard(env).reasons;
  assert.ok(reasons.some((r) => /GAS_MCP_SERVERS github: "auth": "person" needs GATEWAY_SESSION_DOOR/.test(r)));
  assert.ok(reasons.some((r) => /GAS_MCP_SERVERS github: "auth": "person" needs GATEWAY_CREDENTIAL_TICKET_SOCK/.test(r)));
  const wired = productionGuard({ ...env, GATEWAY_SESSION_DOOR: "/run/gas-session/door.sock", GATEWAY_CREDENTIAL_TICKET_SOCK: "/run/gas-cred/ticket.sock" });
  assert.ok(!wired.reasons.some((r) => r.includes("auth")), wired.reasons.join("; "));
});
