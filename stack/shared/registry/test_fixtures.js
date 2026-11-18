// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Fixtures for the registry hop's tests: a minimal zip writer, wheels built
// with it, and a fake PEP 691 index served through a fake fetch.

import { createHash } from "node:crypto";
import { deflateRawSync } from "node:zlib";

export const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** A minimal zip (CRC fields left 0: the reader does not check them), optionally zip64. */
export function zip(files, { zip64 = false } = {}) {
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

/**
 * A wheel for the index: { filename, bytes, metadata }. `tags` defaults to
 * py3-none-any; `metadataName` lets a wheel lie about what it is; `files`
 * adds entries ([name, content, method]).
 */
export function wheel(name, version, requires = [], { tags = "py3-none-any", metadataName = name, files = [], ...rest } = {}) {
  const dist = `${name.replace(/-/g, "_")}-${version}`;
  const metadata = [
    "Metadata-Version: 2.1",
    `Name: ${metadataName}`,
    `Version: ${version}`,
    ...requires.map((r) => `Requires-Dist: ${r}`),
    "",
  ].join("\n");
  const bytes = zip([[`${name.replace(/-/g, "_")}/__init__.py`, ""], [`${dist}.dist-info/METADATA`, metadata], ...files]);
  return { filename: `${dist}-${tags}.whl`, bytes, metadata, ...rest };
}

/**
 * A fake index at https://pypi.test/simple/, its files on https://files.test/.
 * `projects`: { name: [{ filename, bytes, metadata (text, or false for none),
 * servedMetadata (what is served instead), requiresPython, yanked }] }.
 * Anything else answers 404. `calls` lists every URL asked for.
 */
export function fakeIndex(projects, { indexHost = "pypi.test", filesHost = "files.test", api = "1.1" } = {}) {
  const routes = new Map();
  const calls = [];
  for (const [name, list] of Object.entries(projects)) {
    const key = name.toLowerCase().replace(/[-_.]+/g, "-");
    const files = list.map((f) => {
      const url = `https://${filesHost}/packages/${f.filename}`;
      routes.set(url, () => new Response(f.bytes));
      if (f.metadata) routes.set(`${url}.metadata`, () => new Response(f.servedMetadata ?? f.metadata));
      return {
        filename: f.filename,
        url,
        hashes: { sha256: sha256Hex(f.bytes) },
        "requires-python": f.requiresPython ?? null,
        yanked: f.yanked ?? false,
        "core-metadata": f.metadata ? { sha256: sha256Hex(f.metadata) } : false,
        size: f.bytes.length,
      };
    });
    const page = JSON.stringify({ meta: { "api-version": api }, name: key, files });
    routes.set(`https://${indexHost}/simple/${key}/`, () => new Response(page, { headers: { "content-type": "application/vnd.pypi.simple.v1+json" } }));
  }
  return {
    calls,
    routes,
    fetch: async (url, init) => {
      calls.push(url);
      const route = routes.get(url);
      return route ? route(init) : new Response("not found", { status: 404 });
    },
  };
}
