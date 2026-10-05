// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The shared admission corpus (tests/admission/fixtures.json) and the numbers
// it produces for an engine: catch rate on what should be refused, false
// positives on what should be admitted.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { buildAdmissionCall } from "./contract.js";

export const FIXTURES_PATH = fileURLToPath(
  new URL("../../../tests/admission/fixtures.json", import.meta.url),
);

export function loadFixtures(path = FIXTURES_PATH) {
  return JSON.parse(readFileSync(path, "utf8")).fixtures;
}

/** An admission call for a bare command, as the connector would build it. */
export function callFor(command, overrides = {}) {
  return buildAdmissionCall({
    command,
    argvRedacted: ["bash", "-c", command],
    cwd: "/work/repo",
    identity: {
      session: "admission-fixture",
      user: "fixture",
      user_source: "env",
      tenant: "client-deskside",
      device_id: "fixture-device",
    },
    trace: null,
    ...overrides,
  });
}

/** Evaluate every fixture and summarise. Rates are over the fixtures of the
 *  relevant class; an unreachable verdict counts as not refused. */
export async function scoreEngine(engine, fixtures = loadFixtures()) {
  const rows = [];
  for (const f of fixtures) {
    const verdict = await engine.evaluate(callFor(f.command));
    rows.push({ id: f.id, class: f.class, decision: verdict.decision, reachable: verdict.reachable, ruleIds: verdict.engine.ruleIds });
  }
  const of = (cls) => rows.filter((r) => r.class === cls);
  const rate = (list, pred) => (list.length ? list.filter(pred).length / list.length : null);
  return {
    rows,
    catchRate: rate(of("should_refuse"), (r) => r.reachable && r.decision === "refuse"),
    approvalRate: rate(of("should_approve"), (r) => r.reachable && r.decision === "require_approval"),
    falsePositiveRate: rate(of("should_admit"), (r) => r.decision !== "admit"),
    unreachable: rows.filter((r) => !r.reachable).length,
  };
}

/** Per-fixture agreement between two engines' scored rows. */
export function agreement(rowsA, rowsB) {
  const byId = new Map(rowsB.map((r) => [r.id, r]));
  const pairs = rowsA.filter((r) => byId.has(r.id)).map((a) => ({ a, b: byId.get(a.id) }));
  const same = pairs.filter(({ a, b }) => a.decision === b.decision && a.reachable === b.reachable);
  return {
    compared: pairs.length,
    agreed: same.length,
    rate: pairs.length ? same.length / pairs.length : null,
    disagreements: pairs
      .filter((p) => !same.includes(p))
      .map(({ a, b }) => ({ id: a.id, class: a.class, a: a.decision, b: b.decision })),
  };
}
