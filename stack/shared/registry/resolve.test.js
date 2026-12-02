// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { normalizeEgress } from "../catalog.js";
import { createRegistryFetcher } from "./fetch.js";
import { createIndexClient } from "./index_client.js";
import { parseLockfile, parseRequirement } from "./requirements.js";
import {
  guestFrom,
  lockPinsFrom,
  requestKind,
  resolveInstaller,
  resolveLockfile,
  resolveNames,
  screenNames,
} from "./resolve.js";
import { fakeIndex, sha256Hex, wheel } from "./test_fixtures.js";

const PROJECTS = {
  requests: [
    wheel("requests", "2.34.2", [
      "charset_normalizer<4,>=2",
      "idna<4,>=2.5",
      "urllib3<3,>=1.21.1",
      "certifi>=2017.4.17",
      'PySocks!=1.5.7,>=1.5.6; extra == "socks"',
      'old-thing; python_version < "3.10"',
    ]),
  ],
  "charset-normalizer": [
    wheel("charset_normalizer", "3.5.2"),
    wheel("charset_normalizer", "3.5.2", [], { tags: "cp312-cp312-manylinux_2_17_x86_64" }),
    wheel("charset_normalizer", "4.0.0"),
  ],
  idna: [wheel("idna", "3.20"), wheel("idna", "4.0rc1")],
  urllib3: [wheel("urllib3", "2.8.0"), wheel("urllib3", "3.0.0")],
  certifi: [wheel("certifi", "2026.10.23")],
  pysocks: [wheel("PySocks", "1.7.1")],
  onlysource: [{ filename: "onlysource-1.0.tar.gz", bytes: Buffer.from("source"), metadata: false }],
  a: [wheel("a", "1.0", ["b<2"])],
  b: [wheel("b", "1.5"), wheel("b", "2.1")],
  c: [wheel("c", "1.0", ["b>=2"])],
  liar: [wheel("liar", "1.0", [], { metadataName: "other" })],
  future: [wheel("future", "2.0", [], { requiresPython: ">=3.13" }), wheel("future", "1.0", [], { requiresPython: ">=3.8" })],
  pip: [wheel("pip", "26.3")],
};
const hashOf = (project, filename) => sha256Hex(PROJECTS[project].find((f) => f.filename === filename).bytes);
const PIP_SHA = hashOf("pip", "pip-26.3-py3-none-any.whl");
const GUEST = guestFrom({ version: [3, 12, 3], machine: "x86_64", glibc: [2, 39] });

function world(registryOverrides = {}) {
  const [registry] = normalizeEgress([
    {
      audience: "registry",
      slot: "pypi",
      ecosystem: "pypi",
      index: "https://pypi.test/simple/",
      file_hosts: ["files.test"],
      installer: { name: "pip", version: "26.3", sha256: PIP_SHA },
      allow: ["requests"],
      ...registryOverrides,
    },
  ]);
  const idx = fakeIndex(PROJECTS);
  const fetcher = createRegistryFetcher({ hosts: registry.file_hosts, fetchImpl: idx.fetch });
  const index = createIndexClient({ index: registry.index, fetcher });
  return { registry, idx, index, metadataOf: (file) => index.metadata(file) };
}
const names = (...list) => list.map(parseRequirement);

test("a request by name: every dependency from the packages' own metadata, for the sandbox, each with its class", async () => {
  const w = world();
  const set = await resolveNames(names("requests"), { ...w, guest: GUEST });
  assert.deepEqual(
    set.map((p) => [p.name, p.version, p.file.filename, p.requiredBy, p.class]),
    [
      ["requests", "2.34.2", "requests-2.34.2-py3-none-any.whl", null, "green"],
      ["charset_normalizer", "3.5.2", "charset_normalizer-3.5.2-cp312-cp312-manylinux_2_17_x86_64.whl", "requests==2.34.2", "amber"],
      ["idna", "3.20", "idna-3.20-py3-none-any.whl", "requests==2.34.2", "amber"],
      ["urllib3", "2.8.0", "urllib3-2.8.0-py3-none-any.whl", "requests==2.34.2", "amber"],
      ["certifi", "2026.10.23", "certifi-2026.10.23-py3-none-any.whl", "requests==2.34.2", "amber"],
    ],
  );
  assert.equal(set[0].why, "in the catalog's list");
  assert.equal(set[1].why, "not in the catalog's list");
  assert.ok(!w.idx.calls.some((u) => /\/(old-thing|pysocks)\/$/.test(u)), "a dependency whose marker does not hold is not asked about");

  const socks = await resolveNames(names("requests[socks]"), { ...world(), guest: GUEST });
  assert.deepEqual(socks.find((p) => p.key === "pysocks"), { ...socks.find((p) => p.key === "pysocks"), version: "1.7.1", requiredBy: "requests==2.34.2" });
});

test("a package pinned in the work's lockfile is green, and pins the version it resolves to", async () => {
  const w = world();
  const lock = parseLockfile(`idna==3.20 --hash=sha256:${hashOf("idna", "idna-3.20-py3-none-any.whl")}\n`);
  const lockPins = lockPinsFrom(lock, GUEST);
  const set = await resolveNames(names("requests"), { ...w, guest: GUEST, lockPins });
  assert.deepEqual(set.find((p) => p.key === "idna"), { ...set.find((p) => p.key === "idna"), class: "green", why: "pinned in the work's lockfile" });
  assert.deepEqual(
    screenNames(names("requests", "idna", "left-pad"), { registry: w.registry, lockPins }).map((s) => [s.key, s.class]),
    [
      ["requests", "green"],
      ["idna", "green"],
      ["left-pad", "amber"],
    ],
  );
});

test("a rebuild's exact files: each the file the work installed, its class as before; a set that changed or a file gone is refused", async () => {
  const first = await resolveNames(names("requests"), { ...world(), guest: GUEST });
  const exactOf = (set) => new Map(set.map((p) => [p.key, { version: p.version, sha256: p.file.sha256 }]));
  const any = hashOf("charset-normalizer", "charset_normalizer-3.5.2-py3-none-any.whl");
  const exact = exactOf(first);
  exact.set("charset-normalizer", { version: "3.5.2", sha256: any });
  const again = await resolveNames(names("requests==2.34.2"), { ...world(), guest: GUEST, exact });
  assert.deepEqual(
    again.map((p) => [p.key, p.version, p.file.sha256, p.class, p.why]),
    first.map((p) => [p.key, p.version, p.key === "charset-normalizer" ? any : p.file.sha256, p.class, p.why]),
    "the recorded file, not the one the index would pick now, and every class and why as before",
  );
  const [b] = await resolveNames(names("b"), { ...world(), guest: GUEST, exact: new Map([["b", { version: "1.5", sha256: hashOf("b", "b-1.5-py3-none-any.whl") }]]) });
  assert.equal(b.version, "1.5", "not the newer 2.1");

  const gone = exactOf(first);
  gone.set("certifi", { version: "2026.10.23", sha256: "0".repeat(64) });
  await assert.rejects(resolveNames(names("requests==2.34.2"), { ...world(), guest: GUEST, exact: gone }), (e) => e.reason === "restore_file_gone" && /certifi==2026\.10\.23/.test(e.message));
  const fewer = exactOf(first);
  fewer.delete("certifi");
  await assert.rejects(resolveNames(names("requests==2.34.2"), { ...world(), guest: GUEST, exact: fewer }), (e) => e.reason === "restore_changed" && /certifi \(for requests==2\.34\.2\)/.test(e.message));
  const more = exactOf(first);
  more.set("pysocks", { version: "1.7.1", sha256: hashOf("pysocks", "PySocks-1.7.1-py3-none-any.whl") });
  await assert.rejects(resolveNames(names("requests==2.34.2"), { ...world(), guest: GUEST, exact: more }), (e) => e.reason === "restore_changed" && /pysocks/.test(e.message));
});

test("source only is amber; a conflict, an unknown name, a lying wheel, nothing for this Python: refused or skipped", async () => {
  const [sdist] = await resolveNames(names("onlysource"), { ...world(), guest: GUEST });
  assert.deepEqual([sdist.kind, sdist.class, sdist.why], ["sdist", "amber", "ships only source: building it runs its own code"]);
  await assert.rejects(resolveNames(names("a", "c"), { ...world(), guest: GUEST }), (e) => e.reason === "conflict" && /pin the set/.test(e.message));
  await assert.rejects(resolveNames(names("nope"), { ...world(), guest: GUEST }), { reason: "unknown_package" });
  await assert.rejects(resolveNames(names("liar"), { ...world(), guest: GUEST }), { reason: "metadata_mismatch" });
  const [future] = await resolveNames(names("future"), { ...world(), guest: GUEST });
  assert.equal(future.version, "1.0", "2.0 needs Python 3.13");
  await assert.rejects(resolveNames(names("future>=2"), { ...world(), guest: GUEST }), { reason: "no_compatible_file" });
});

test("a tainted session asks only for the work's lockfile; a request is one or the other", () => {
  assert.equal(requestKind({ tainted: false, packages: ["requests"] }), "names");
  assert.equal(requestKind({ tainted: true, lockfile: "requirements.txt" }), "lockfile");
  assert.throws(() => requestKind({ tainted: true, packages: ["requests"] }), { reason: "tainted_name_request" });
  assert.throws(() => requestKind({ tainted: false, packages: ["requests"], lockfile: "requirements.txt" }), { reason: "bad_request" });
  assert.throws(() => requestKind({ tainted: false }), { reason: "bad_request" });
});

test("the lockfile as a whole: each entry for the sandbox, found by its hash", async () => {
  const w = world();
  const pin = (name, file) => `${name} --hash=sha256:${hashOf(...file)}`;
  const lock = parseLockfile(
    [
      pin("requests==2.34.2", ["requests", "requests-2.34.2-py3-none-any.whl"]),
      pin("charset-normalizer==3.5.2", ["charset-normalizer", "charset_normalizer-3.5.2-cp312-cp312-manylinux_2_17_x86_64.whl"]),
      pin("idna==3.20", ["idna", "idna-3.20-py3-none-any.whl"]),
      pin("urllib3==2.8.0", ["urllib3", "urllib3-2.8.0-py3-none-any.whl"]),
      pin("certifi==2026.10.23", ["certifi", "certifi-2026.10.23-py3-none-any.whl"]),
      `colorama==0.4.6 ; sys_platform == "win32" --hash=sha256:${"c".repeat(64)}`,
    ].join("\n"),
  );
  const set = await resolveLockfile(lock, { ...w, guest: GUEST });
  assert.deepEqual(set.map((p) => [p.key, p.class]), [
    ["requests", "green"],
    ["charset-normalizer", "green"],
    ["idna", "green"],
    ["urllib3", "green"],
    ["certifi", "green"],
  ]);
  const wrong = parseLockfile(`idna==3.20 --hash=sha256:${"0".repeat(64)}`);
  await assert.rejects(resolveLockfile(wrong, { ...w, guest: GUEST }), { reason: "lockfile_hash_not_found" });
  const twice = parseLockfile(`${pin("idna==3.20", ["idna", "idna-3.20-py3-none-any.whl"])}\n${pin("idna==3.20", ["idna", "idna-3.20-py3-none-any.whl"])}`);
  await assert.rejects(resolveLockfile(twice, { ...w, guest: GUEST }), { reason: "lockfile_duplicate" });
});

test("the installer is the catalog's pip, found by the catalog's sha256", async () => {
  const w = world();
  const installer = await resolveInstaller({ ...w, guest: GUEST });
  assert.deepEqual([installer.file.filename, installer.file.sha256], ["pip-26.3-py3-none-any.whl", PIP_SHA]);
  const other = world({ installer: { name: "pip", version: "26.3", sha256: "f".repeat(64) } });
  await assert.rejects(resolveInstaller({ ...other, guest: GUEST }), { reason: "installer_not_found" });
});
