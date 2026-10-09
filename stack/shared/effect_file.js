// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// File adapter: freeze is content-addressed bytes. Precondition is dest
// content hash (zeros if missing). The broker mints file.write grants and
// does not learn the filesystem. apply is not wired. Dest is a relative
// path, never a credential.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { posix, resolve, sep } from "node:path";

import { EFFECT_TYPE, canonicalDest } from "./effect_grant.js";

export const FILE_EMPTY = "0".repeat(40);

function sha256(buf) {
  return `sha256:${createHash("sha256").update(buf).digest("hex")}`;
}

export function freezeFile(bytes) {
  if (bytes == null) return { ok: false, reason: "no_bytes", manifest: [] };
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(String(bytes));
  const hash = sha256(buf);
  return { ok: true, reason: null, manifest: [{ path: "bytes", hash }], hash, bytes: buf };
}

export function filePrecondition(destRoot, dest) {
  const canon = canonicalDest({ dest, effect_type: EFFECT_TYPE.fileWrite }, null);
  if (!canon) return { ok: false, reason: "bad_dest", precondition: null, abs: null };
  const abs = resolve(destRoot, ...canon.path.split(posix.sep));
  const root = resolve(destRoot);
  if (!abs.startsWith(root + sep) && abs !== root) {
    return { ok: false, reason: "bad_dest", precondition: null, abs: null };
  }
  if (!existsSync(abs)) return { ok: true, reason: null, precondition: FILE_EMPTY, abs };
  return { ok: true, reason: null, precondition: sha256(readFileSync(abs)), abs };
}

/** Broker mints file.write grants. This adapter does not write dest. */
export function applyFile(_args = {}) {
  return { ok: false, reason: "not_wired", status: null };
}

export { FILE_EMPTY as ZERO_LIKE_FILE };
