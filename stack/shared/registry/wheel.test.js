// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { zip } from "./test_fixtures.js";
import { inspectWheel, parseWheelFilename, wheelScore } from "./wheel.js";

const GUEST = { version: [3, 12, 3], machine: "x86_64", glibc: [2, 39] };

test("wheel filenames, scored for the session sandbox's interpreter", () => {
  const score = (f) => wheelScore(parseWheelFilename(f), GUEST);
  assert.ok(
    score("charset_normalizer-3.5.2-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl") >
      score("charset_normalizer-3.5.2-py3-none-any.whl"),
  );
  assert.ok(score("cryptography-46.0.0-cp311-abi3-manylinux_2_34_x86_64.whl") > 0);
  assert.ok(score("torch-2.5.1+rocm6.2-cp312-cp312-linux_x86_64.whl") > 0, "a local version, on the generic Linux tag");
  assert.equal(score("six-1.17.0-py2.py3-none-any.whl"), 11);
  for (const f of [
    "numpy-2.3.0-cp313-cp313-manylinux_2_28_x86_64.whl",
    "numpy-2.3.0-cp312-cp312-manylinux_2_40_x86_64.whl",
    "numpy-2.3.0-cp312-cp312-musllinux_1_2_x86_64.whl",
    "numpy-2.3.0-cp312-cp312-manylinux_2_28_aarch64.whl",
    "pywin32-311-cp312-cp312-win_amd64.whl",
    "legacy-1.0-py2-none-any.whl",
  ]) {
    assert.equal(score(f), 0, f);
  }
  assert.equal(parseWheelFilename("requests-2.34.2.tar.gz"), null);
  assert.equal(parseWheelFilename("pkg-latest-py3-none-any.whl"), null);
  assert.equal(parseWheelFilename("Foo_Bar-1.0-1-py3-none-any.whl").key, "foo-bar");
});

test("what a wheel holds, read from its zip directory: METADATA, .pth files, paths outside it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "registry-wheel-"));
  try {
    const metadata = [
      "Metadata-Version: 2.1",
      "Name: demo",
      "Version: 1.0",
      "Requires-Python: >=3.8",
      "Requires-Dist: idna<4,>=2.5",
      'Requires-Dist: PySocks!=1.5.7,>=1.5.6; extra == "socks"',
      "",
      "Requires-Dist: in-the-description",
    ].join("\n");
    const path = join(dir, "demo-1.0-py3-none-any.whl");
    writeFileSync(
      path,
      zip([
        ["demo/__init__.py", "x = 1\n"],
        ["demo-1.0.dist-info/METADATA", metadata],
        ["demo-1.0.dist-info/RECORD", "", 0],
        ["demo_hook.pth", "import demo\n"],
        ["demo-1.0.data/purelib/other.pth", "import os\n"],
        ["demo/data/not_a_hook.pth", "", 0],
        ["../escape.py", "x\n", 0],
      ]),
    );
    const facts = inspectWheel(path);
    assert.equal(facts.entries, 7);
    assert.deepEqual(facts.pth, ["demo_hook.pth", "demo-1.0.data/purelib/other.pth"]);
    assert.deepEqual(facts.unsafe, ["../escape.py"]);
    assert.deepEqual(facts.metadata, {
      name: "demo",
      version: "1.0",
      requiresPython: ">=3.8",
      requiresDist: ["idna<4,>=2.5", 'PySocks!=1.5.7,>=1.5.6; extra == "socks"'],
    });

    const big = join(dir, "big-1.0-py3-none-any.whl");
    writeFileSync(big, zip([["big-1.0.dist-info/METADATA", "Name: big\nVersion: 1.0\n"]], { zip64: true }));
    assert.equal(inspectWheel(big).metadata.name, "big", "a zip64 wheel");

    const two = join(dir, "two-1.0-py3-none-any.whl");
    writeFileSync(two, zip([["a-1.0.dist-info/METADATA", "Name: a\n"], ["b-1.0.dist-info/METADATA", "Name: b\n"]]));
    assert.throws(() => inspectWheel(two), /one METADATA/);

    const notZip = join(dir, "x-1.0-py3-none-any.whl");
    writeFileSync(notZip, "not a zip");
    assert.throws(() => inspectWheel(notZip), /not a zip/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
