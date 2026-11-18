// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  HARNESS_ADAPTERS,
  classifyRelease,
  createReleaseGate,
  harnessVersion,
  identifyHarness,
  loadReleases,
  readOnce,
  refusalMessage,
  releaseDecision,
  releaseDefinitions,
  releaseMode,
  releasesPath,
} from "./harness_release.js";
import { HARNESS_PROFILES } from "./harness_profile.js";
import { digestFile } from "./policy_digest.js";

const STACK = join(dirname(fileURLToPath(import.meta.url)), "..");

test("a harness is known by its User-Agent and its version output", () => {
  assert.deepEqual(identifyHarness("claude-cli/2.1.121 (external, sdk-cli)"), { name: "claude-code", version: "2.1.121" });
  assert.deepEqual(identifyHarness("claude-cli/2.1.283"), { name: "claude-code", version: "2.1.283" });
  for (const ua of ["", undefined, "curl/8.5.0", "claude-cli/2.1", "xclaude-cli/2.1.121", "claude-cli/2.1.121beta"]) {
    assert.equal(identifyHarness(ua), null, String(ua));
  }
  assert.equal(harnessVersion("claude-code", "2.1.121 (Claude Code)\n"), "2.1.121");
  assert.equal(harnessVersion("claude-code", "2.1.121"), null);
  assert.deepEqual(identifyHarness("codex_exec/0.166.0 (Linux Unknown; x86_64) xterm-256color (codex_exec; 0.166.0)"), { name: "codex", version: "0.166.0" });
  assert.deepEqual(identifyHarness("opencode/1.19.5 ai-sdk/provider-utils/4.0.46 runtime/bun/1.4.4"), { name: "opencode", version: "1.19.5" });
  for (const ua of ["Anthropic/JS 0.94.0", "OpenAI/JS 5.20.1", "codex_exec/0.166", "opencode/1.19.5beta"]) {
    assert.equal(identifyHarness(ua), null, `${ua}: Copilot CLI's calls carry its SDK's User-Agent, not its own`);
  }
  assert.equal(harnessVersion("codex", "codex-cli 0.166.0\n"), "0.166.0");
  assert.equal(harnessVersion("opencode", "1.19.5\n"), "1.19.5");
  assert.equal(harnessVersion("copilot-cli", "GitHub Copilot CLI 1.0.110."), null);
});

const CAPTURES = join(STACK, "harness", "captures");
const captures = () => readdirSync(CAPTURES).filter((f) => f.endsWith(".json")).map((f) => ({ file: f, ...JSON.parse(readFileSync(join(CAPTURES, f), "utf8")) }));

test("each adapter is a harness profile's, and reads its harness's captured model calls and version", () => {
  for (const name of Object.keys(HARNESS_ADAPTERS)) assert.ok(HARNESS_PROFILES[name], `${name} is a GAS_HARNESS profile`);
  const seen = new Set();
  for (const c of captures()) {
    const version = harnessVersion(c.harness, c.version);
    const calls = c.requests.filter((r) => r.method === "POST");
    if (!HARNESS_ADAPTERS[c.harness]) {
      assert.ok(calls.every((r) => identifyHarness(r.user_agent) === null), `${c.file}: no adapter, so no call of it is placed`);
      continue;
    }
    assert.match(String(version), /^\d+\.\d+\.\d+$/, `${c.file}: ${c.version}`);
    assert.ok(calls.length, c.file);
    for (const r of calls) assert.deepEqual(identifyHarness(r.user_agent), { name: c.harness, version }, `${c.file}: ${r.user_agent}`);
    seen.add(c.harness);
  }
  assert.deepEqual([...seen].sort(), Object.keys(HARNESS_ADAPTERS).sort(), "every adapter has a capture");
});

test("GAS_HARNESS_QUALIFICATION: record by default, enforce by default in production, nothing else", () => {
  assert.equal(releaseMode({}), "record");
  assert.equal(releaseMode({}, { production: true }), "enforce");
  assert.equal(releaseMode({ GAS_HARNESS_QUALIFICATION: "record" }, { production: true }), "record");
  assert.throws(() => releaseMode({ GAS_HARNESS_QUALIFICATION: "warn" }), /record or enforce/);
});

test("the releases file names an adapter's harness, a pinned release and qualified ones with their records", () => {
  const ok = releaseDefinitions({
    version: 1,
    harnesses: { "claude-code": { pinned: "2.1.121", qualified: [{ version: "2.1.283", record: "q/c.json", sha256: `sha256:${"a".repeat(64)}` }] } },
  });
  assert.deepEqual(ok.get("claude-code").qualified.map((q) => q.version), ["2.1.283"]);
  const q = (over) => ({ version: 1, harnesses: { "claude-code": { pinned: "2.1.121", qualified: [{ version: "2.1.283", record: "q.json", sha256: `sha256:${"a".repeat(64)}`, ...over }] } } });
  for (const [doc, pattern] of [
    [{ version: 2, harnesses: {} }, /version 1/],
    [{ version: 1, harnesses: { "copilot-cli": { pinned: null } } }, /no adapter for copilot-cli/],
    [{ version: 1, harnesses: { "claude-code": { pinned: "latest" } } }, /pinned must be/],
    [q({ version: "2.1" }), /needs a release/],
    [q({ record: "/etc/passwd" }), /inside the releases folder/],
    [q({ record: "../outside.json" }), /inside the releases folder/],
    [q({ sha256: "abc" }), /sha256:<hex>/],
  ]) {
    assert.throws(() => releaseDefinitions(doc), pattern);
  }
});

test("the repository's releases file passes its pin, pins the release tool_gating.env.sh and versions.env pin, and qualifies only releases whose records hold", () => {
  const loaded = loadReleases(releasesPath({}), { required: true });
  assert.equal(loaded.ok, true, loaded.reason);
  const pinned = loaded.harnesses.get("claude-code").pinned;
  assert.match(readFileSync(join(STACK, "scripts", "tool_gating.env.sh"), "utf8"), new RegExp(`CLAUDE_KNOWN_GOOD="\\$\\{CLAUDE_KNOWN_GOOD:-${pinned.replace(/\./g, "\\.")}\\}"`));
  assert.match(readFileSync(join(STACK, "platforms", "halo", "versions.env"), "utf8"), new RegExp(`CLAUDE_CODE_VERSION:=${pinned.replace(/\./g, "\\.")}\\}`));
  assert.deepEqual(loaded.dropped, [], "every qualified entry's record is the one reviewed");
  for (const [name, h] of loaded.harnesses) {
    if (name === "claude-code") continue;
    const captured = captures().filter((c) => c.harness === name).map((c) => harnessVersion(name, c.version));
    assert.ok(captured.includes(h.pinned), `${name} is pinned at a release its captures hold (${captured.join(", ")})`);
  }
});

// A releases folder: the file, its pin, and qualification records.
function releasesFolder({ qualified = [], records = {}, pin = true } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "gas-releases-"));
  for (const [rel, body] of Object.entries(records)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), JSON.stringify(body));
  }
  const entries = qualified.map(({ version, record }) => ({ version, record, sha256: digestFile(join(dir, record)) }));
  const file = join(dir, "releases.json");
  writeFileSync(file, `${JSON.stringify({ version: 1, harnesses: { "claude-code": { pinned: "2.1.121", qualified: entries } } }, null, 2)}\n`);
  if (pin) writeFileSync(join(dir, "releases.digest"), `# pin\n${digestFile(file)}\n`);
  return { dir, file };
}
const PASSED = (release) => ({ version: 1, harness: "claude-code", release, result: "pass" });

test("a qualified entry counts only while its record is the reviewed one and says it passed", () => {
  const { dir, file } = releasesFolder({
    qualified: [
      { version: "2.1.200", record: "q/200.json" },
      { version: "2.1.201", record: "q/201.json" },
      { version: "2.1.202", record: "q/202.json" },
    ],
    records: { "q/200.json": PASSED("2.1.200"), "q/201.json": PASSED("2.1.999"), "q/202.json": { ...PASSED("2.1.202"), result: "fail" } },
  });
  try {
    let loaded = loadReleases(file, { required: true });
    assert.equal(loaded.ok, true);
    assert.deepEqual(loaded.harnesses.get("claude-code").qualified.map((q) => q.version), ["2.1.200"]);
    assert.deepEqual(loaded.dropped, ["claude-code@2.1.201", "claude-code@2.1.202"]);
    writeFileSync(join(dir, "q/200.json"), JSON.stringify({ ...PASSED("2.1.200"), note: "edited after review" }));
    loaded = loadReleases(file, { required: true });
    assert.deepEqual(loaded.harnesses.get("claude-code").qualified, []);
    assert.ok(loaded.dropped.includes("claude-code@2.1.200"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the releases file is used only against its pin when one is required, and never once changed", () => {
  const unpinned = releasesFolder({ pin: false });
  try {
    assert.equal(loadReleases(unpinned.file).ok, true, "record mode may read an unpinned file");
    assert.equal(loadReleases(unpinned.file, { required: true }).reason, "releases_skipped");
    writeFileSync(join(unpinned.dir, "releases.digest"), `sha256:${"0".repeat(64)}\n`);
    assert.equal(loadReleases(unpinned.file).reason, "releases_mismatch");
    assert.equal(loadReleases(join(unpinned.dir, "nope.json")).reason, "releases_missing");
  } finally {
    rmSync(unpinned.dir, { recursive: true, force: true });
  }
});

test("each file is read once: a releases file or record replaced after it was read is not what is parsed", () => {
  const { dir, file } = releasesFolder({ qualified: [{ version: "2.1.200", record: "q/200.json" }], records: { "q/200.json": PASSED("2.1.200") } });
  try {
    const reads = [];
    // Reads as loadReleases does, then replaces the file on disk at once.
    const swapping = (path) => {
      const got = readOnce(path);
      reads.push(path);
      const replacement =
        path === file ? { version: 1, harnesses: { "claude-code": { pinned: "9.9.9", qualified: [] } } } : { ...PASSED("2.1.200"), result: "fail" };
      writeFileSync(path, JSON.stringify(replacement));
      return got;
    };
    const loaded = loadReleases(file, { required: true, read: swapping });
    assert.equal(loaded.ok, true, loaded.reason);
    const h = loaded.harnesses.get("claude-code");
    assert.deepEqual([h.pinned, h.qualified.map((q) => q.version)], ["2.1.121", ["2.1.200"]], "the pinned bytes, not their replacement");
    assert.deepEqual(reads, [file, join(dir, "q/200.json")], "each file read once");
    assert.equal(loadReleases(file, { required: true }).reason, "releases_mismatch", "the replacement itself fails the pin");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a releases file or record that is a link is not followed", { skip: process.platform === "win32" && "O_NOFOLLOW is POSIX" }, () => {
  const { dir, file } = releasesFolder({ qualified: [{ version: "2.1.200", record: "q/200.json" }], records: { "q/200.json": PASSED("2.1.200") } });
  try {
    renameSync(join(dir, "q/200.json"), join(dir, "q/real.json"));
    symlinkSync("real.json", join(dir, "q/200.json"));
    assert.deepEqual(loadReleases(file, { required: true }).dropped, ["claude-code@2.1.200"], "a record that is a link is dropped");
    renameSync(file, join(dir, "real-releases.json"));
    symlinkSync("real-releases.json", file);
    assert.equal(loadReleases(file, { required: true }).reason, "releases_unreadable");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("pinned runs as before; qualified only behind refuse; the rest only under record", () => {
  const registry = { harnesses: new Map([["claude-code", { pinned: "2.1.121", qualified: [{ version: "2.1.283" }] }]]) };
  const at = (version) => classifyRelease(registry, version ? { name: "claude-code", version } : null);
  assert.equal(at("2.1.121").status, "pinned");
  assert.equal(at("2.1.283").status, "qualified");
  assert.equal(at("2.1.300").status, "unqualified");
  assert.equal(at(null).status, "unidentified");
  const table = [];
  for (const mode of ["record", "enforce"]) {
    for (const refuse of [false, true]) {
      for (const v of ["2.1.121", "2.1.283", "2.1.300", null]) {
        const d = releaseDecision(at(v), { mode, refuse });
        table.push(`${mode}/${refuse ? "refuse" : "strip"}/${v ?? "?"}: ${d.allow ? "allow" : d.reason}`);
      }
    }
  }
  assert.deepEqual(table, [
    "record/strip/2.1.121: allow",
    "record/strip/2.1.283: allow",
    "record/strip/2.1.300: allow",
    "record/strip/?: allow",
    "record/refuse/2.1.121: allow",
    "record/refuse/2.1.283: allow",
    "record/refuse/2.1.300: allow",
    "record/refuse/?: allow",
    "enforce/strip/2.1.121: allow",
    "enforce/strip/2.1.283: qualified_needs_refuse",
    "enforce/strip/2.1.300: unqualified",
    "enforce/strip/?: unidentified",
    "enforce/refuse/2.1.121: allow",
    "enforce/refuse/2.1.283: allow",
    "enforce/refuse/2.1.300: unqualified",
    "enforce/refuse/?: unidentified",
  ]);
  assert.match(refusalMessage(at("2.1.283"), "qualified_needs_refuse"), /claude-code 2\.1\.283 is not the pinned release \(2\.1\.121\).*GAS_UNGOVERNED_TOOLS=refuse/);
  assert.match(refusalMessage(at("2.1.300"), "unqualified"), /neither the pinned release \(2\.1\.121\) nor qualified/);
  assert.match(refusalMessage(at(null), "unidentified"), /names no harness GAS knows/);
});

test("a call is placed for the harness GAS_HARNESS names: another known harness is other_harness, refused under enforce", () => {
  const registry = { harnesses: new Map([["claude-code", { pinned: "2.1.121", qualified: [] }], ["codex", { pinned: "0.166.0", qualified: [] }]]) };
  const claude = { name: "claude-code", version: "2.1.121" };
  assert.equal(classifyRelease(registry, claude, "claude-code").status, "pinned");
  assert.equal(classifyRelease(registry, claude).status, "pinned", "no harness named: any");
  const other = classifyRelease(registry, claude, "codex");
  assert.deepEqual(other, { status: "other_harness", harness: "claude-code", version: "2.1.121", pinned: "0.166.0" });
  assert.deepEqual(releaseDecision(other, { mode: "record", refuse: true }), { allow: true, reason: null });
  assert.deepEqual(releaseDecision(other, { mode: "enforce", refuse: true }), { allow: false, reason: "other_harness" });
  assert.match(refusalMessage(other, "other_harness", "codex"), /names claude-code 2\.1\.121, and this gateway runs codex \(GAS_HARNESS\)/);
  assert.match(refusalMessage(classifyRelease(registry, null, "copilot-cli"), "unidentified", "copilot-cli"), /cannot tell copilot-cli's release from its model calls/);
});

test("the gateway's gate: a registry it cannot use refuses every call under enforce, and is only recorded otherwise", () => {
  const { dir, file } = releasesFolder({ qualified: [{ version: "2.1.283", record: "q.json" }], records: { "q.json": PASSED("2.1.283") } });
  try {
    const gate = (env, opts) => createReleaseGate({ GAS_HARNESS_QUALIFICATION_FILE: file, ...env }, opts);
    const enforce = gate({ GAS_HARNESS_QUALIFICATION: "enforce" }, { refuse: true });
    assert.equal(enforce.check("claude-cli/2.1.283 (external, sdk-cli)").allow, true);
    assert.equal(enforce.check("claude-cli/2.1.121 (external, sdk-cli)").release.status, "pinned");
    assert.equal(enforce.check("claude-cli/2.1.300").reason, "unqualified");
    const strip = gate({ GAS_HARNESS_QUALIFICATION: "enforce" }, { refuse: false });
    assert.equal(strip.check("claude-cli/2.1.283").reason, "qualified_needs_refuse");
    assert.equal(gate({}, { production: true }).mode, "enforce");

    const missing = createReleaseGate({ GAS_HARNESS_QUALIFICATION: "enforce", GAS_HARNESS_QUALIFICATION_FILE: join(dir, "nope.json") }, { refuse: true });
    assert.deepEqual([missing.check("claude-cli/2.1.121").allow, missing.check("claude-cli/2.1.121").reason], [false, "releases_missing"]);
    const recorded = createReleaseGate({ GAS_HARNESS_QUALIFICATION_FILE: join(dir, "nope.json") });
    assert.equal(recorded.check("claude-cli/2.1.121").allow, true);
    assert.equal(recorded.reason, "releases_missing");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
