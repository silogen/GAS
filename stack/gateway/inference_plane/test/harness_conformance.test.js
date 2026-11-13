// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Each harness profile against what its harness really sends: the captures
// in stack/harness/captures (scripts/capture_harness.mjs, one per harness
// release). For every model call that offers tools, the profile must name
// back exactly the tools the gateway's /mcp listed, strip-all must keep all
// of them, and no call in the history may count as ungoverned. A profile with
// no capture, or a capture on a wire GAS does not govern yet, is a todo.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { wireFor } from "../wires.js";
import { HARNESS_PROFILES, toolNaming } from "../../../shared/harness_profile.js";
import { offerOnlyServedTools, stripUngovernedTools, ungovernedToolUses } from "../../../shared/ingress.js";

const CAPTURES = join(dirname(fileURLToPath(import.meta.url)), "../../../harness/captures");
const captures = existsSync(CAPTURES)
  ? readdirSync(CAPTURES)
      .filter((f) => f.endsWith(".json"))
      .sort()
      .map((f) => ({ file: f, ...JSON.parse(readFileSync(join(CAPTURES, f), "utf8")) }))
  : [];

for (const id of Object.keys(HARNESS_PROFILES)) {
  if (!captures.some((c) => c.harness === id)) test(`${id}: no capture yet`, { todo: "scripts/capture_harness.mjs" }, () => {});
}

const clone = (v) => JSON.parse(JSON.stringify(v));

for (const c of captures) {
  const profile = HARNESS_PROFILES[c.harness];
  const calls = c.requests.filter((r) => r.method === "POST" && r.body && typeof r.body === "object");
  const wires = [...new Set(calls.map((r) => r.wire ?? r.path))];
  const ungoverned = wires.filter((w) => !calls.some((r) => (r.wire ?? r.path) === w && wireFor(r.path)));
  const name = `${c.file}: ${c.harness} ${c.version ?? ""} on ${wires.join(", ") || "no model call"}`;
  const todo = !profile ? `no profile for ${c.harness}` : ungoverned.length ? `GAS governs no ${ungoverned.join(", ")} wire yet` : false;

  test(name, { todo }, () => {
    if (todo) return;
    assert.ok(c.served?.includes("run"), "the capture lists the gateway's tools");
    assert.ok(c.run_called, "the harness offered run in a form the stand-in found");
    assert.ok(calls.length, "the harness made a model call");
    const naming = toolNaming({ profile, server: c.mcp_server ?? "axis", own: new Set(c.served) });
    const own = new Set(c.served);
    for (const [i, r] of calls.entries()) {
      const wire = wireFor(r.path);
      assert.ok(profile.wires.includes(wire.id), `request ${i}: ${wire.id} is not a wire the ${profile.id} profile names`);
      const { shape } = wire;
      const tools = shape.tools(r.body) ?? [];
      if (tools.length) {
        const named = new Set(tools.map((t) => naming.tool(shape.toolName(t), shape.toolNamespace(t))).filter((t) => t !== null));
        assert.deepEqual([...named].sort(), [...own].sort(), `request ${i}: the profile names back every tool /mcp listed, and no other`);

        const all = clone(r.body);
        const removed = offerOnlyServedTools(all, naming, null, shape);
        const kept = shape.tools(all) ?? [];
        const keptOwn = kept.filter((t) => naming.tool(shape.toolName(t), shape.toolNamespace(t)) !== null);
        assert.equal(keptOwn.length, own.size, `request ${i}: strip-all keeps every gateway tool`);
        assert.ok(
          kept.every((t) => naming.served(shape.toolLabel(t), shape.toolNamespace(t))),
          `request ${i}: strip-all keeps only the gateway's tools and the harness's bookkeeping`,
        );
        assert.ok(removed.every((n) => naming.tool(n) === null), `request ${i}: strip-all removes none of the gateway's tools`);

        const some = clone(r.body);
        const stripped = stripUngovernedTools(some, naming, null, shape);
        assert.ok(stripped.every((n) => naming.tool(n) === null), `request ${i}: strip removes none of the gateway's tools`);
      }
      assert.deepEqual(ungovernedToolUses(clone(r.body), naming, null, shape), [], `request ${i}: no call in the history is ungoverned`);
    }
  });
}
