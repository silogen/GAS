// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// LAYA selector (open-source, local, Jev-compatible). Unit-tested with an
// injected fake Laya (no 1.7 GB model): mapping to the JEV-shaped scores
// decideBroker consumes, the classifyTurn integration, and fail-closed behavior.

import { test } from "node:test";
import assert from "node:assert/strict";

import { callLayaLocal, __setLayaLoaderForTests } from "../../../shared/laya_selector.js";
import { loadCatalogFile, defaultCatalogPath } from "../../../shared/catalog.js";
import { decideBroker, classifyTurnEnvelope } from "../../../shared/catalog_admit.js";
import { classifyTurn } from "../turn_classify.js";

const catalog = loadCatalogFile(defaultCatalogPath());

// A fake LAYA: returns { answers: { id: { noul } } } for the given questions.
function fakeLaya(scores) {
  return {
    systemOne(state, questions) {
      const answers = {};
      for (const id of Object.keys(questions)) answers[id] = { noul: scores[id] ?? 0.05 };
      return { answers, usage: { input_tokens: 7 } };
    },
  };
}

test("callLayaLocal maps LAYA answers to the JEV-shaped { label: { noul } }", async () => {
  const laya = fakeLaya({ Investigation: 0.96, Testing: 0.2, Remediation: 0.1, Research: 0.1 });
  const out = await callLayaLocal({ catalog, state: "look at the logs", laya });
  assert.equal(out.source, "laya");
  assert.equal(out.replay, false);
  assert.equal(out.questions.Investigation.noul, 0.96);
  assert.equal(out.questions.Testing.noul, 0.2);
  // and it drives decideBroker + the turn collapse exactly like JEV
  const decided = decideBroker({ catalog, jev: out });
  assert.equal(classifyTurnEnvelope(decided).envelope, "ReadOnly");
});

test("LAYA scoring high on Testing yields ExecuteLocal; on Remediation stays held", async () => {
  const t = await callLayaLocal({ catalog, state: "run the tests", laya: fakeLaya({ Testing: 0.95 }) });
  assert.equal(classifyTurnEnvelope(decideBroker({ catalog, jev: t })).envelope, "ExecuteLocal");
  const r = await callLayaLocal({ catalog, state: "apply the fix", laya: fakeLaya({ Remediation: 0.95 }) });
  const col = classifyTurnEnvelope(decideBroker({ catalog, jev: r }));
  assert.equal(col.envelope, "WriteCapable");
  assert.equal(col.approval, "require_approval");
});

test("callLayaLocal throws on a malformed response (missing answers)", async () => {
  await assert.rejects(
    () => callLayaLocal({ catalog, state: "x", laya: { systemOne: () => ({ nope: true }) } }),
    /missing answers/,
  );
});

test("callLayaLocal times out a hung model (fail-closed upstream)", async () => {
  const hung = { systemOne: () => new Promise(() => {}) };
  await assert.rejects(() => callLayaLocal({ catalog, state: "x", laya: hung, timeoutMs: 50 }), /timeout/);
});

test("classifyTurn with LEMON_CLASSIFY_MODE=laya uses LAYA (via the loader) and classifies", async () => {
  __setLayaLoaderForTests(async () => fakeLaya({ Investigation: 0.97 }));
  try {
    const r = await classifyTurn("investigate and read the logs", { LEMON_CLASSIFY_MODE: "laya" });
    assert.equal(r.envelope, "ReadOnly");
    assert.equal(r.source, "laya");
  } finally {
    __setLayaLoaderForTests(null);
  }
});

test("classifyTurn fails closed to ReadOnly when LAYA cannot load", async () => {
  __setLayaLoaderForTests(async () => { throw new Error("no model"); });
  try {
    const r = await classifyTurn("apply the production fix", { LEMON_CLASSIFY_MODE: "laya" });
    assert.equal(r.envelope, "ReadOnly");
    assert.equal(r.source, "fail_closed");
  } finally {
    __setLayaLoaderForTests(null);
  }
});
