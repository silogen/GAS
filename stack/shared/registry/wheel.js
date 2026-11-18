// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Wheels: the filename and its tags, matched against the session sandbox's
// interpreter, and what a wheel holds, read from its zip directory on the
// host without unpacking or running anything. Reads from a file, not a
// buffer, so a multi-gigabyte wheel (zip64) costs only its directory.

import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { inflateRawSync } from "node:zlib";

import { parseVersion } from "./pep440.js";
import { normalizeName } from "./requirements.js";

const WHEEL_RE = /^([^-]+)-([^-]+)(?:-(\d[^-]*))?-([^-]+)-([^-]+)-([^-]+)\.whl$/;
const LEGACY_MANYLINUX = { manylinux1: [2, 5], manylinux2010: [2, 12], manylinux2014: [2, 17] };
const EOCD = 0x06054b50;
const EOCD64 = 0x06064b50;
const EOCD64_LOCATOR = 0x07064b50;
const CENTRAL = 0x02014b50;
const LOCAL = 0x04034b50;
const MAX_DIRECTORY = 64 * 1024 * 1024;
const MAX_METADATA = 1024 * 1024;

/** { name, key, version, build, py, abi, plat }, or null for a name that is not a wheel's. */
export function parseWheelFilename(filename) {
  const m = WHEEL_RE.exec(String(filename ?? ""));
  if (!m || !parseVersion(m[2])) return null;
  return {
    name: m[1],
    key: normalizeName(m[1]),
    version: m[2],
    build: m[3] ?? null,
    py: m[4].split("."),
    abi: m[5].split("."),
    plat: m[6].split("."),
  };
}

function platformScore(plat, guest) {
  if (plat === "any") return 1;
  if (plat === `linux_${guest.machine}`) return 1;
  let glibc;
  let arch;
  const modern = /^manylinux_(\d+)_(\d+)_(.+)$/.exec(plat);
  if (modern) {
    glibc = [Number(modern[1]), Number(modern[2])];
    arch = modern[3];
  } else {
    const legacy = /^(manylinux1|manylinux2010|manylinux2014)_(.+)$/.exec(plat);
    if (!legacy) return 0;
    glibc = LEGACY_MANYLINUX[legacy[1]];
    arch = legacy[2];
  }
  if (arch !== guest.machine) return 0;
  return glibc[0] < guest.glibc[0] || (glibc[0] === guest.glibc[0] && glibc[1] <= guest.glibc[1]) ? 2 : 0;
}

/**
 * 0 when the wheel cannot install on the guest (CPython `version`, `machine`,
 * `glibc` [major, minor]); otherwise higher for a more specific build.
 */
export function wheelScore(tags, guest) {
  const [major, minor] = guest.version;
  const cp = `cp${major}${minor}`;
  let best = 0;
  for (const py of tags.py) {
    for (const abi of tags.abi) {
      let a = 0;
      if (py === cp && abi === cp) a = 3;
      else if (abi === "abi3" && /^cp3\d+$/.test(py) && Number(py.slice(3)) <= minor) a = 2;
      else if (abi === "none" && [cp, `py${major}`, `py${major}${minor}`].includes(py)) a = 1;
      if (!a) continue;
      for (const plat of tags.plat) {
        const p = platformScore(plat, guest);
        if (p) best = Math.max(best, a * 10 + p);
      }
    }
  }
  return best;
}

function readAt(fd, length, position) {
  const buf = Buffer.alloc(length);
  let got = 0;
  while (got < length) {
    const n = readSync(fd, buf, got, length - got, position + got);
    if (n === 0) throw new Error("the zip ends early");
    got += n;
  }
  return buf;
}

function zip64Extra(cd, at, len, entry) {
  for (let e = at; e + 4 <= at + len; ) {
    const id = cd.readUInt16LE(e);
    const size = cd.readUInt16LE(e + 2);
    if (id === 0x0001) {
      let q = e + 4;
      for (const field of ["uncompressed", "compressed", "localOffset"]) {
        if (entry[field] === 0xffffffff) {
          entry[field] = Number(cd.readBigUInt64LE(q));
          q += 8;
        }
      }
      return;
    }
    e += 4 + size;
  }
}

function readDirectory(fd) {
  const size = fstatSync(fd).size;
  const tailLength = Math.min(size, 65557);
  const tail = readAt(fd, tailLength, size - tailLength);
  let at = -1;
  for (let i = tailLength - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === EOCD) {
      at = i;
      break;
    }
  }
  if (at < 0) throw new Error("not a zip file");
  let count = tail.readUInt16LE(at + 10);
  let cdSize = tail.readUInt32LE(at + 12);
  let cdOffset = tail.readUInt32LE(at + 16);
  if (count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const locator = at - 20;
    if (locator < 0 || tail.readUInt32LE(locator) !== EOCD64_LOCATOR) throw new Error("a zip64 file without its locator");
    const record = readAt(fd, 56, Number(tail.readBigUInt64LE(locator + 8)));
    if (record.readUInt32LE(0) !== EOCD64) throw new Error("a zip64 file without its directory record");
    count = Number(record.readBigUInt64LE(32));
    cdSize = Number(record.readBigUInt64LE(40));
    cdOffset = Number(record.readBigUInt64LE(48));
  }
  if (cdSize > MAX_DIRECTORY || cdOffset + cdSize > size) throw new Error("the zip directory is out of range");
  const cd = readAt(fd, cdSize, cdOffset);
  const entries = [];
  let p = 0;
  for (let i = 0; i < count; i++) {
    if (p + 46 > cd.length || cd.readUInt32LE(p) !== CENTRAL) throw new Error("a broken zip directory entry");
    const nameLength = cd.readUInt16LE(p + 28);
    const extraLength = cd.readUInt16LE(p + 30);
    const commentLength = cd.readUInt16LE(p + 32);
    const entry = {
      name: cd.toString("utf8", p + 46, p + 46 + nameLength),
      method: cd.readUInt16LE(p + 10),
      compressed: cd.readUInt32LE(p + 20),
      uncompressed: cd.readUInt32LE(p + 24),
      localOffset: cd.readUInt32LE(p + 42),
    };
    zip64Extra(cd, p + 46 + nameLength, extraLength, entry);
    entries.push(entry);
    p += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

function readEntry(fd, entry, max) {
  if (entry.uncompressed > max) throw new Error(`${entry.name} is larger than ${max} bytes`);
  const header = readAt(fd, 30, entry.localOffset);
  if (header.readUInt32LE(0) !== LOCAL) throw new Error(`a broken local header for ${entry.name}`);
  const data = readAt(fd, entry.compressed, entry.localOffset + 30 + header.readUInt16LE(26) + header.readUInt16LE(28));
  if (entry.method === 0) return data;
  if (entry.method === 8) return inflateRawSync(data, { maxOutputLength: max });
  throw new Error(`${entry.name} uses zip method ${entry.method}`);
}

/** Header fields of a METADATA file (RFC 822 style); the body is ignored. */
export function parseMetadata(text) {
  const fields = {};
  let last = null;
  for (const line of String(text ?? "").split(/\r?\n/)) {
    if (!line) break;
    if (/^[ \t]/.test(line) && last) {
      last.push(`${last.pop()} ${line.trim()}`);
      continue;
    }
    const m = /^([A-Za-z0-9-]+):\s?(.*)$/.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    last = fields[key] ??= [];
    last.push(m[2].trim());
  }
  return {
    name: fields.name?.[0] ?? null,
    version: fields.version?.[0] ?? null,
    requiresPython: fields["requires-python"]?.[0] ?? "",
    requiresDist: fields["requires-dist"] ?? [],
  };
}

const unsafePath = (name) => name.startsWith("/") || name.startsWith("\\") || /^[A-Za-z]:/.test(name) || name.split(/[\\/]/).includes("..");
// Files that land at the top of site-packages, where Python runs .pth files on every start.
const startupHook = (name) => /^[^/]+\.pth$/.test(name) || /^[^/]+\.data\/(purelib|platlib)\/[^/]+\.pth$/.test(name);

/**
 * What a wheel on disk holds: its entry count, the .pth files it installs,
 * paths outside its root, and its METADATA. Throws on a file that is not a
 * readable wheel.
 */
export function inspectWheel(path) {
  const fd = openSync(path, "r");
  try {
    const entries = readDirectory(fd);
    const metadataEntries = entries.filter((e) => /^[^/]+\.dist-info\/METADATA$/.test(e.name));
    if (metadataEntries.length !== 1) throw new Error(`a wheel has one METADATA, this one ${metadataEntries.length}`);
    const metadata = parseMetadata(readEntry(fd, metadataEntries[0], MAX_METADATA).toString("utf8"));
    return {
      entries: entries.length,
      pth: entries.map((e) => e.name).filter(startupHook),
      unsafe: entries.map((e) => e.name).filter(unsafePath),
      metadata,
    };
  } finally {
    closeSync(fd);
  }
}
