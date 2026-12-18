// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { LAYERS, layerOf, parseLayers } from "./trace_layers.js";
import { BROKER_EVENTS } from "../broker/protocol.js";
import {
  APPROVAL_EVENTS,
  SERVICE_EVENTS,
  STAGING_EVENTS,
  SUBAGENT_EVENTS,
  buildServiceEvent,
  buildStagingEvent,
} from "../gateway/tool_plane/sqlite_events.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";

const STACK = fileURLToPath(new URL("..", import.meta.url));

function sources(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((d) => {
    const at = join(dir, d.name);
    if (d.isDirectory()) return d.name === "node_modules" || d.name === "testing" ? [] : sources(at);
    return /\.(m?js)$/.test(d.name) && !/\.test\.m?js$/.test(d.name) ? [at] : [];
  });
}

// Every name the code emits as an event: the literals, and the families a
// builder names from a list of kinds.
function writtenEvents() {
  const names = new Set([
    ...BROKER_EVENTS,
    ...SUBAGENT_EVENTS.map((k) => `axis.subagent.${k}`),
    ...APPROVAL_EVENTS.map((k) => `axis.approval.${k}`),
    ...SERVICE_EVENTS.map((k) => `axis.service_${k}`),
    ...STAGING_EVENTS.map((k) => `axis.staging.${k}`),
  ]);
  for (const dir of ["gateway", "shared", "broker", "claude_code_hook", "approver"]) {
    let files = [];
    try {
      files = sources(join(STACK, dir));
    } catch {
      continue;
    }
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      // `event: "…"`, `#emit("…"`, a builder given its name (outsideEvent("…")), and either side of a ternary that picks one.
      for (const m of text.matchAll(/(?:event:\s*|#emit\(\s*|Event\(\s*)"([a-z_]+(?:\.[a-z_]+)+)"/g)) names.add(m[1]);
      for (const m of text.matchAll(/\?\s*"((?:axis|llm)\.[a-z_]+(?:\.[a-z_]+)*)"\s*:\s*"((?:axis|llm)\.[a-z_]+(?:\.[a-z_]+)*)"/g)) {
        names.add(m[1]);
        names.add(m[2]);
      }
    }
  }
  return [...names].sort();
}

test("every event the code emits has a layer", () => {
  const names = writtenEvents();
  for (const n of [
    "axis.outside_call", "axis.fetch.intent", "axis.project_out", "axis.sandbox_release", "axis.subagent.end", "llm.request",
    "axis.pull_request", "axis.pull_request.intent", "axis.service.intent", "axis.service.redeemed",
    "axis.service_open", "axis.service_traffic", "axis.service_close", "axis.staging.commit", "axis.staging.release_refused",
  ]) {
    assert.ok(names.includes(n), `the scan missed ${n}`);
  }
  assert.deepEqual(names.filter((n) => !layerOf(n)), []);
});

test("the service and staging events, as their builders name them, are work", () => {
  const identity = new SessionIdentity({ AXIS_SESSION: "sess-layers", AXIS_USER: "alice", AXIS_LEASE_ID: "L-1" });
  const names = [
    ...SERVICE_EVENTS.map((kind) => buildServiceEvent(identity, kind, {}).event),
    ...STAGING_EVENTS.map((kind) => buildStagingEvent(identity, kind, {}).event),
  ];
  assert.ok(names.includes("axis.service_open") && names.includes("axis.staging.release_held"), names.join(" "));
  assert.deepEqual(names.filter((n) => layerOf(n) !== "work"), []);
});

test("each layer holds what it says: the work, what it was allowed, the record's integrity", () => {
  const of = (...names) => names.map(layerOf);
  assert.deepEqual(
    of("axis.session_start", "llm.request", "axis.toolcall", "axis.subagent.end", "axis.project_landed", "axis.sandbox_release",
      "axis.pull_request", "axis.service.intent", "axis.service_traffic", "axis.staging.release"),
    Array(10).fill("work"),
  );
  assert.deepEqual(
    of("axis.approval.decided", "axis.approval.recorded", "axis.turn_end", "axis.authority.changed", "axis.taint", "axis.lineage.resume_offer", "axis.policy.changed", "axis.desk_mcp",
      "axis.service.redeemed"),
    Array(9).fill("authority"),
  );
  assert.deepEqual(of("axis.ledger.integrity", "broker.authority_manifest"), ["ledger", "ledger"]);
  assert.equal(layerOf("axis.something_new"), null, "a name no rule knows has no layer");
});

test("a layers setting names layers or all, and nothing else", () => {
  assert.deepEqual([...parseLayers(undefined)], LAYERS);
  assert.deepEqual([...parseLayers("all")], LAYERS);
  assert.deepEqual([...parseLayers(" work , ledger")], ["work", "ledger"]);
  assert.throws(() => parseLayers("work,audit"), /unknown layer audit/);
});
