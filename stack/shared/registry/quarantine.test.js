// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { normalizeEgress } from "../catalog.js";
import { createRegistryFetcher } from "./fetch.js";
import { createQuarantine } from "./quarantine.js";
import { fakeIndex, sha256Hex, wheel } from "./test_fixtures.js";

const WHEELS = {
  demo: wheel("demo", "1.0", ["idna>=2"]),
  hook: wheel("hook", "1.0", [], { files: [["hook_startup.pth", "import hook\n"]] }),
  escape: wheel("escape", "1.0", [], { files: [["../outside.py", "x\n", 0]] }),
  pip: wheel("pip", "26.3"),
};
const fileOf = (w) => ({ filename: w.filename, url: `https://files.test/packages/${w.filename}`, sha256: sha256Hex(w.bytes), size: w.bytes.length });
const pkg = (key, overrides = {}) => ({
  name: key,
  key,
  version: "1.0",
  kind: "wheel",
  file: fileOf(WHEELS[key]),
  requiresDist: key === "demo" ? ["idna>=2"] : [],
  class: "green",
  ...overrides,
});

function registry(extra = {}) {
  return normalizeEgress([
    {
      audience: "registry",
      slot: "pypi",
      ecosystem: "pypi",
      index: "https://pypi.test/simple/",
      file_hosts: ["files.test"],
      installer: { name: "pip", version: "26.3", sha256: sha256Hex(WHEELS.pip.bytes) },
      ...extra,
    },
  ])[0];
}

async function withQuarantine(fn, { screening } = {}) {
  const root = await mkdtemp(join(tmpdir(), "registry-quarantine-"));
  try {
    const idx = fakeIndex({ demo: [WHEELS.demo], hook: [WHEELS.hook], escape: [WHEELS.escape], pip: [WHEELS.pip] });
    const fetcher = createRegistryFetcher({ hosts: ["pypi.test", "files.test"], fetchImpl: idx.fetch });
    await fn({ root, idx, fetcher, q: createQuarantine({ root, fetcher, ...(screening ? { screening } : {}) }) });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test("a file is fetched into the cache once, checked against its sha256, and kept by it", async () => {
  await withQuarantine(async ({ idx, q }) => {
    const first = await q.admit(pkg("demo"), { registry: registry() });
    assert.equal(first.fetched, true);
    assert.deepEqual(first.findings, []);
    assert.equal(first.verdict.verdict, "pass");
    const again = await q.admit(pkg("demo"), { registry: registry() });
    assert.equal(again.fetched, false, "a later session takes it from the cache");
    assert.equal(again.verdict.cached, true);
    assert.equal(idx.calls.filter((u) => u.endsWith(WHEELS.demo.filename)).length, 1);

    const wrong = pkg("demo", { file: { ...fileOf(WHEELS.demo), sha256: "0".repeat(64) } });
    await assert.rejects(q.admit(wrong, { registry: registry() }), { reason: "hash_mismatch" });
    assert.ok(!existsSync(join(q.dirs.cache, "0".repeat(64))), "nothing is cached under a hash it does not have");
    assert.deepEqual(readdirSync(q.dirs.incoming), [], "and nothing is left behind");
  });
});

test("a cached file that is not the one its sha256 names is refused and set aside, and the next install fetches it again", async () => {
  await withQuarantine(async ({ idx, q }) => {
    const pipPkg = pkg("pip", { name: "pip", version: "26.3", requiresDist: [] });
    for (const [p, w] of [[pkg("demo"), WHEELS.demo], [pipPkg, WHEELS.pip]]) {
      const first = await q.admit(p, { registry: registry() });
      // The same name, version and dependencies, so only the hash tells them apart.
      const changed = wheel(p.key, p.version, p.requiresDist, { files: [[`${p.key}/changed.py`, "x = 1\n"]] });
      writeFileSync(first.path, changed.bytes);
      await assert.rejects(q.admit(p, { registry: registry() }), { reason: "cache_mismatch" });
      assert.ok(!existsSync(first.path), `${p.key}: the changed file is not left where the next install would take it`);
      const again = await q.admit(p, { registry: registry() });
      assert.equal(again.fetched, true, `${p.key}: the next install fetches the published file again`);
      assert.equal(sha256Hex(readFileSync(again.path)), sha256Hex(w.bytes));
    }
    assert.equal(idx.calls.filter((u) => u.endsWith(WHEELS.pip.filename)).length, 2);
  });
});

test("what a wheel holds: a .pth file is amber unless the catalog allows it; a path outside it, or METADATA that is not the published one, is refused", async () => {
  await withQuarantine(async ({ q }) => {
    const held = await q.admit(pkg("hook"), { registry: registry() });
    assert.deepEqual(held.findings, ["installs hook_startup.pth, which Python runs on every start"]);
    const allowed = await q.admit(pkg("hook"), { registry: registry({ allow_pth: ["hook"] }) });
    assert.deepEqual(allowed.findings, []);
    await assert.rejects(q.admit(pkg("escape"), { registry: registry() }), { reason: "unsafe_path" });
    await assert.rejects(q.admit(pkg("demo", { requiresDist: ["idna>=2", "requests"] }), { registry: registry() }), { reason: "metadata_mismatch" });
    await assert.rejects(q.admit(pkg("demo", { version: "2.0" }), { registry: registry() }), { reason: "metadata_mismatch" });
    await assert.rejects(q.admit(pkg("demo", { file: { ...fileOf(WHEELS.demo), filename: "../demo.whl" } }), { registry: registry() }), { reason: "bad_file_name" });
  });
});

test("the screening stage's verdict is kept by sha256 and rules version: the same rules do not screen a file again, new rules do", async () => {
  const seen = [];
  const rules = (version, verdict = "pass", reasons = []) => ({
    rules: version,
    screen: async ({ pkg: p }) => {
      seen.push([version, p.key]);
      return { verdict, reasons };
    },
  });
  const root = await mkdtemp(join(tmpdir(), "registry-screening-"));
  try {
    const idx = fakeIndex({ demo: [WHEELS.demo] });
    const fetcher = createRegistryFetcher({ hosts: ["files.test"], fetchImpl: idx.fetch });
    await createQuarantine({ root, fetcher, screening: rules("r1") }).admit(pkg("demo"), { registry: registry() });
    await createQuarantine({ root, fetcher, screening: rules("r1") }).admit(pkg("demo"), { registry: registry() });
    const held = await createQuarantine({ root, fetcher, screening: rules("r2", "hold", ["an install script reaches for the network"]) }).admit(pkg("demo"), {
      registry: registry(),
    });
    assert.deepEqual(seen, [
      ["r1", "demo"],
      ["r2", "demo"],
    ]);
    assert.deepEqual(held.findings, ["an install script reaches for the network"]);
    await assert.rejects(
      createQuarantine({ root, fetcher, screening: rules("r3", "refuse", ["known bad"]) }).admit(pkg("demo"), { registry: registry() }),
      { reason: "screened_out" },
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("deliver copies the checked files into the drop folder, with the requirements file the install takes", async () => {
  await withQuarantine(async ({ root, q }) => {
    const demo = await q.admit(pkg("demo"), { registry: registry() });
    const pip = await q.admit(pkg("pip", { name: "pip", version: "26.3", requiresDist: [] }), { registry: registry() });
    const drop = join(root, "lease", "inbox", "registry", "receipt-1");
    const delivered = q.deliver([demo], pip, drop);
    assert.deepEqual(delivered, [{ name: "demo", version: "1.0", filename: WHEELS.demo.filename, sha256: sha256Hex(WHEELS.demo.bytes) }]);
    assert.deepEqual(readdirSync(drop).sort(), [WHEELS.demo.filename, WHEELS.pip.filename, "requirements.txt"].sort());
    assert.equal(readFileSync(join(drop, "requirements.txt"), "utf8"), `demo==1.0 --hash=sha256:${sha256Hex(WHEELS.demo.bytes)}\n`);
  });
});
