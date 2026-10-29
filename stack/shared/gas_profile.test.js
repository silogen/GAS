// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  assertPlatformReady,
  assertProductionReady,
  brokerProductionGuard,
  isProduction,
  layaResolvable,
  platformGuard,
  productionGuard,
  verifyCatalogPin,
} from "./gas_profile.js";
import { digestFile } from "./policy_digest.js";
import { defaultCatalogPath } from "./catalog.js";

test("Windows refuses to start without a session sandbox; Linux does not need one", () => {
  const g = platformGuard({}, "win32");
  assert.equal(g.ok, false);
  assert.match(g.reasons[0], /no host AXIS.*SANDBOX_SOCKET/);
  assert.throws(() => assertPlatformReady({ SANDBOX_SOCKET: " " }, "win32"), /refused to start/);
  assert.doesNotThrow(() => assertPlatformReady({ SANDBOX_SOCKET: "\\\\.\\pipe\\gas-sandbox" }, "win32"));
  assert.equal(platformGuard({}, "linux").ok, true);
});

test("dev profile is a no-op", () => {
  assert.equal(isProduction({}), false);
  assert.equal(productionGuard({}).ok, true);
  assert.doesNotThrow(() => assertProductionReady({}));
});

test("production refuses replay, keyword, classify-off, self-approval, no policy authority, ingress off, missing sandbox or broker", () => {
  const g = productionGuard({
    GAS_PROFILE: "production",
    LEMON_CLASSIFY: "off",
    LEMON_CLASSIFY_MODE: "keyword",
    AXIS_JEV_REPLAY: "/tmp/jev.replay.json",
    AXIS_CONSULT_REPLAY: "/tmp/consult.json",
    GATEWAY_APPROVER: "ops",
    GAS_POLICY_AUTHORITY: "none",
    GAS_INGRESS: "off",
    GAS_LEASE_LIMITS: "off",
  });
  assert.equal(g.ok, false);
  assert.ok(g.reasons.includes("LEMON_CLASSIFY=off"));
  assert.ok(g.reasons.includes("keyword selector"));
  assert.ok(g.reasons.includes("AXIS_JEV_REPLAY"));
  assert.ok(g.reasons.includes("AXIS_CONSULT_REPLAY"));
  assert.ok(g.reasons.includes("GATEWAY_APPROVER self-approval"));
  assert.ok(g.reasons.includes("GAS_POLICY_AUTHORITY=none"));
  assert.ok(g.reasons.includes("GAS_INGRESS=off"));
  assert.ok(g.reasons.includes("GAS_LEASE_LIMITS=off"));
  assert.ok(g.reasons.includes("SANDBOX_SOCKET unset"));
  assert.ok(g.reasons.includes("GAS_BROKER_SOCKET unset"));
});

const CONSULT = { DEFENSECLAW_CONSULT: "enforce", DEFENSECLAW_TOKEN_FILE: fileURLToPath(import.meta.url) };
const LEDGER = {
  LEDGER_SIGNER: "tpm",
  LEDGER_TPM_AUTH_FILE: fileURLToPath(import.meta.url),
  LEDGER_TPM_PUBKEY_FILE: fileURLToPath(import.meta.url),
  LEDGER_WITNESS_URL: "https://witness.example:13470",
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

test("production allows llm only with a pinned model, a loopback URL, and the LAYA cross-check", () => {
  const base = {
    GAS_PROFILE: "production",
    LEMON_CLASSIFY_MODE: "llm",
    SANDBOX_SOCKET: "/run/s.sock",
    GAS_BROKER_SOCKET: "/run/gas-broker/gateway.sock",
    ...CONSULT,
  };
  const ok = productionGuard({ ...base, AXIS_SELECTOR_MODEL: "Qwen3-Coder-30B-A3B-Instruct-Q4_K_M" });
  assert.deepEqual(ok.reasons, layaResolvable() ? [] : ["llm cross-check needs @receptron/laya"]);
  assert.equal(ok.selector, "llm");

  const off = productionGuard({ ...base, AXIS_SELECTOR_MODEL: "m", AXIS_SELECTOR_CROSSCHECK: "off" });
  assert.ok(off.reasons.includes("AXIS_SELECTOR_CROSSCHECK=off"));

  const unpinned = productionGuard(base);
  assert.ok(unpinned.reasons.includes("llm selector needs AXIS_SELECTOR_MODEL"));

  const remote = productionGuard({ ...base, AXIS_SELECTOR_MODEL: "m", AXIS_SELECTOR_URL: "https://llm.example.com" });
  assert.ok(remote.reasons.includes("llm selector URL must be loopback; got llm.example.com"));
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

test("assertProductionReady throws a single refused error", () => {
  assert.throws(
    () => assertProductionReady({ GAS_PROFILE: "production" }),
    /GAS_PROFILE=production refused/,
  );
});
