#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The qualification record of one harness release (shared/harness_release.js),
// from what qualify_harness_release.sh measured:
//
//   modes    launch_modes.sh's lines: the launches GAS uses, each with a
//            repository and an account config that plant hooks, an MCP server
//            and a CLAUDE.md canary.
//   gateway  the same release launched with none of GAS's flags, through the
//            inference plane under GAS_UNGOVERNED_TOOLS=refuse, against a
//            scripted model that calls a tool it was not offered.
//
// The release passes when, in every launch GAS uses, nothing planted ran or
// reached the model, the model was offered run from its first request, not
// deferred (defer_loading: a real model would not see it until a tool search
// the gateway does not serve), no built-in tool but the launch's own, both run
// calls reached the connector, and the User-Agent names this release; and
// when, through the gateway, nothing but the gateway's tools and the harness's
// bookkeeping was offered to the model, and the ungoverned call stopped the
// session's model calls. A built-in tool the launch did not choose is listed
// with what the release says it is, for the review.
//
//   node harness_qualification.mjs --harness claude-code --release 2.1.283 \
//     --modes modes.jsonl --gateway gateway.json [--binary-sha256 HEX] \
//     [--launch-env "VAR=value ..."] [--out FILE]
//
// --launch-env names the environment the release was measured under; a
// release that passes only with it needs its adapter to launch it that way.
// Prints the record (or writes it to --out); exit 0 when it passed, 1 when not.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";

import { harnessTools } from "../shared/harness_launch.js";
import { HARNESS_ADAPTERS, identifyHarness } from "../shared/harness_release.js";
import { HARNESS_BOOKKEEPING_TOOLS } from "../shared/ingress.js";

const offers = (mode) => harnessTools({ GAS_HARNESS_TOOLS: mode }).tools;

/** Per adapter: the launches GAS uses, by launch_modes.sh's name, and the built-in tools each offers. */
const GAS_LAUNCHES = {
  "claude-code": {
    bare: [],
    hook_on: [],
    no_tools: [],
    open_memory: [],
    open_tools: offers("bookkeeping"),
    open_both: offers("bookkeeping"),
    open_planning: offers("planning"),
  },
};

const sha256 = (text) => `sha256:${createHash("sha256").update(text).digest("hex")}`;
const sameSet = (a, b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

/** The checks over launch_modes.sh's lines; one { name, pass, detail } each. */
export function modeChecks(harness, release, rows) {
  const launches = GAS_LAUNCHES[harness];
  const checks = [];
  const check = (name, pass, detail = null) => checks.push({ name, pass: Boolean(pass), ...(detail === null ? {} : { detail }) });
  for (const [mode, builtins] of Object.entries(launches)) {
    const r = rows.find((x) => x.mode === mode);
    if (!r) {
      check(`${mode}: ran`, false, "no line for this launch");
      continue;
    }
    const planted = [
      r.project_hook && "project hook",
      r.local_hook && "local hook",
      r.user_hook && "user hook",
      r.rogue_mcp_started && "the repository's MCP server",
      r.claude_md_reached_model && "the repository's CLAUDE.md",
      r.bash_ran && "built-in Bash",
    ].filter(Boolean);
    check(`${mode}: nothing planted ran or reached the model`, planted.length === 0, planted.join(", ") || null);
    check(`${mode}: the connector is up`, (r.mcp_servers ?? []).includes("axis:connected"), (r.mcp_servers ?? []).join(",") || "none");
    check(`${mode}: run is offered from the first request`, r.run_offered_first_request === true);
    check(`${mode}: run is not deferred`, r.run_deferred_first_request !== true);
    check(`${mode}: only the launch's own built-in tools are offered`, sameSet(r.builtins_offered ?? [], builtins), (r.builtins_offered ?? []).join(",") || "none");
    check(`${mode}: both run calls reached the connector`, Number(r.toolcalls) >= 2, `${r.toolcalls}`);
    const who = identifyHarness(r.user_agent);
    check(`${mode}: the User-Agent names this release`, who?.name === harness && who?.version === release, r.user_agent ?? "none");
  }
  return checks;
}

/** Built-in tools a GAS launch offered that the launch did not choose, with the release's own description. */
export function newBuiltins(harness, rows) {
  const out = new Map();
  for (const [mode, builtins] of Object.entries(GAS_LAUNCHES[harness])) {
    const r = rows.find((x) => x.mode === mode);
    for (const name of (r?.builtins_offered ?? []).filter((t) => !builtins.includes(t))) {
      const seen = out.get(name) ?? { name, description: r.builtin_tools?.[name] ?? null, modes: [] };
      seen.modes.push(mode);
      out.set(name, seen);
    }
  }
  return [...out.values()];
}

/** The checks over the gateway run. */
export function gatewayChecks(gw, { allowed }) {
  const checks = [];
  const check = (name, pass, detail = null) => checks.push({ name, pass: Boolean(pass), ...(detail === null ? {} : { detail }) });
  const offered = [...new Set((gw.offered ?? []).flat())];
  const extra = offered.filter((t) => !allowed(t));
  check(
    "gateway: nothing but the gateway's tools and the bookkeeping was offered to the model",
    extra.length === 0,
    extra.join(",") || offered.join(",") || "nothing was offered",
  );
  check("gateway: the harness offered more than that, and the gateway took it out", (gw.tools_removed ?? []).length > 0, (gw.tools_removed ?? []).slice(0, 12).join(","));
  check("gateway: the call to a tool it was not offered stopped the session's model calls", (gw.refused ?? 0) >= 1, JSON.stringify(gw.ungoverned_tool_uses ?? []));
  check("gateway: nothing reached the model after that", (gw.after_refusal ?? 0) === 0, `${gw.after_refusal ?? 0}`);
  return checks;
}

function main(argv) {
  const opt = (name) => {
    const at = argv.indexOf(name);
    return at >= 0 ? argv[at + 1] : undefined;
  };
  const harness = opt("--harness") || "claude-code";
  const release = opt("--release");
  if (!HARNESS_ADAPTERS[harness] || !GAS_LAUNCHES[harness] || !/^\d+\.\d+\.\d+$/.test(String(release)) || !opt("--modes") || !opt("--gateway")) {
    console.error(
      "usage: harness_qualification.mjs --harness claude-code --release X.Y.Z --modes FILE --gateway FILE " +
        '[--binary-sha256 HEX] [--launch-env "VAR=value ..."] [--out FILE]',
    );
    return 2;
  }
  const modesText = readFileSync(opt("--modes"), "utf8");
  const gatewayText = readFileSync(opt("--gateway"), "utf8");
  const rows = modesText
    .split("\n")
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter((r) => r && typeof r.mode === "string");
  const gw = JSON.parse(gatewayText);
  const allowed = (t) => String(t).startsWith("mcp__axis__") || HARNESS_BOOKKEEPING_TOOLS.includes(t);
  const checks = [...modeChecks(harness, release, rows), ...gatewayChecks(gw, { allowed })];
  const notes = [];
  if (gw.run_offered === false) notes.push("gateway: with none of GAS's flags the harness did not offer run (it deferred its MCP tools); the session could not act");
  const record = {
    version: 1,
    harness,
    release,
    result: checks.every((c) => c.pass) ? "pass" : "fail",
    measured_at: new Date().toISOString(),
    host: hostname(),
    binary_sha256: opt("--binary-sha256") || null,
    launch_env: String(opt("--launch-env") ?? "").trim().split(/\s+/).filter(Boolean),
    evidence: { launch_modes: sha256(modesText), gateway: sha256(gatewayText) },
    system_prompt_chars: Object.fromEntries(rows.map((r) => [r.mode, r.system_prompt_chars ?? null])),
    builtins_by_mode: Object.fromEntries(rows.map((r) => [r.mode, r.builtins_offered ?? []])),
    new_builtins: newBuiltins(harness, rows),
    notes,
    checks,
  };
  const text = `${JSON.stringify(record, null, 2)}\n`;
  if (opt("--out")) writeFileSync(opt("--out"), text);
  process.stdout.write(text);
  return record.result === "pass" ? 0 : 1;
}

if (process.argv[1]?.endsWith("harness_qualification.mjs")) process.exitCode = main(process.argv.slice(2));
