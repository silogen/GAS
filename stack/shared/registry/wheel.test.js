// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";

import { inspectWheel, parseWheelFilename, wheelScore } from "./wheel.js";

const GUEST = { version: [3, 12, 3], machine: "x86_64", glibc: [2, 39] };

/** A minimal zip (CRC fields left 0: the reader does not check them), optionally zip64. */
function zip(files, { zip64 = false } = {}) {
  const parts = [];
  const central = [];
  let offset = 0;
  for (const [name, content, method = 8] of files) {
    const data = Buffer.from(content);
    const body = method === 8 ? deflateRawSync(data) : data;
    const nameBytes = Buffer.from(name);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    parts.push(local, nameBytes, body);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(method, 10);
    entry.writeUInt32LE(body.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(nameBytes.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, nameBytes);
    offset += 30 + nameBytes.length + body.length;
  }
  const cd = Buffer.concat(central);
  parts.push(cd);
  if (zip64) {
    const record = Buffer.alloc(56);
    record.writeUInt32LE(0x06064b50, 0);
    record.writeBigUInt64LE(44n, 4);
    record.writeBigUInt64LE(BigInt(files.length), 24);
    record.writeBigUInt64LE(BigInt(files.length), 32);
    record.writeBigUInt64LE(BigInt(cd.length), 40);
    record.writeBigUInt64LE(BigInt(offset), 48);
    const locator = Buffer.alloc(20);
    locator.writeUInt32LE(0x07064b50, 0);
    locator.writeBigUInt64LE(BigInt(offset + cd.length), 8);
    locator.writeUInt32LE(1, 16);
    parts.push(record, locator);
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(zip64 ? 0xffff : files.length, 8);
  end.writeUInt16LE(zip64 ? 0xffff : files.length, 10);
  end.writeUInt32LE(zip64 ? 0xffffffff : cd.length, 12);
  end.writeUInt32LE(zip64 ? 0xffffffff : offset, 16);
  parts.push(end);
  return Buffer.concat(parts);
}

test("wheel filenames, scored for the session sandbox's interpreter", () => {
  const score = (f) => wheelScore(parseWheelFilename(f), GUEST);
  assert.ok(
    score("charset_normalizer-3.5.2-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl") >
      score("charset_normalizer-3.5.2-py3-none-any.whl"),
  );
  assert.ok(score("cryptography-46.0.0-cp311-abi3-manylinux_2_34_x86_64.whl") > 0);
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
