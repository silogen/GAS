// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { createRegistryFetcher } from "./fetch.js";
import { createIndexClient } from "./index_client.js";
import { fakeIndex, wheel } from "./test_fixtures.js";

function client(projects, options) {
  const idx = fakeIndex(projects, options);
  const fetcher = createRegistryFetcher({ hosts: ["pypi.test", "files.test"], fetchImpl: idx.fetch });
  return { idx, index: createIndexClient({ index: "https://pypi.test/simple/", fetcher }) };
}

test("a project's files, with their hashes and published metadata", async () => {
  const w = wheel("demo", "1.0", ["idna>=2"]);
  const { idx, index } = client({ demo: [w, { filename: "demo-0.9.tar.gz", bytes: Buffer.from("source"), metadata: false, yanked: true }] });
  const files = await index.files("Demo");
  assert.deepEqual(
    files.map((f) => [f.filename, f.yanked, Boolean(f.coreMetadata)]),
    [
      ["demo-1.0-py3-none-any.whl", false, true],
      ["demo-0.9.tar.gz", true, false],
    ],
  );
  assert.equal(files[0].url, "https://files.test/packages/demo-1.0-py3-none-any.whl");
  assert.deepEqual((await index.metadata(files[0])).requiresDist, ["idna>=2"]);
  await assert.rejects(index.metadata(files[1]), { reason: "metadata_unavailable" });
  await index.files("demo");
  assert.equal(idx.calls.filter((u) => u.endsWith("/simple/demo/")).length, 1, "a page is read once");
});

test("a page that is not PEP 691 JSON, another API, an unknown project, or metadata that is not the one hashed, is refused", async () => {
  const w = wheel("demo", "1.0");
  const { idx, index } = client({ demo: [{ ...w, servedMetadata: "Name: demo\nVersion: 6.6.6\n" }] });
  await assert.rejects(index.files("nope"), { reason: "unknown_package" });
  const [file] = await index.files("demo");
  await assert.rejects(index.metadata(file), { reason: "hash_mismatch" });
  idx.routes.set("https://pypi.test/simple/text/", () => new Response("<html>"));
  await assert.rejects(index.files("text"), { reason: "index_not_json" });
  const old = client({ demo: [w] }, { api: "2.0" });
  await assert.rejects(old.index.files("demo"), { reason: "index_api_version" });
});
