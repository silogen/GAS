// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// PEP 508 requirements, and the hash-pinned requirements file the registry
// hop takes as a lockfile. Anything that would say where a package comes
// from (a URL, a path, an index, an include) is refused: the catalog says that.

import { parseSpecifiers } from "./pep440.js";

const NAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
const HASH_RE = /^--hash[= ]sha256:([0-9a-f]{64})$/i;
// Options a hash-pinned file may carry that change nothing the hop decides.
const HARMLESS_OPTIONS = new Set(["--require-hashes", "--prefer-binary"]);

export const normalizeName = (name) => String(name).toLowerCase().replace(/[-_.]+/g, "-");
export const isValidName = (name) => NAME_RE.test(String(name ?? ""));

/** { name, key, extras, specs, marker }. Throws on a URL, a path, or anything not PEP 508. */
export function parseRequirement(text) {
  const line = String(text ?? "").trim();
  const semi = line.indexOf(";");
  const head = (semi >= 0 ? line.slice(0, semi) : line).trim();
  const marker = semi >= 0 ? line.slice(semi + 1).trim() : "";
  if (head.includes("@") || head.includes("/") || head.includes("\\")) {
    throw new Error(`a requirement by URL or path is not allowed: ${line}`);
  }
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*(.*)$/.exec(head);
  if (!m || !isValidName(m[1])) throw new Error(`not a requirement: ${line}`);
  let specText = m[3].trim();
  if (specText.startsWith("(")) {
    if (!specText.endsWith(")")) throw new Error(`not a requirement: ${line}`);
    specText = specText.slice(1, -1);
  }
  const extras = m[2] ? m[2].split(",").map((s) => s.trim()).filter(Boolean) : [];
  if (extras.some((e) => !isValidName(e))) throw new Error(`not an extra: ${line}`);
  return { name: m[1], key: normalizeName(m[1]), extras, specs: parseSpecifiers(specText), marker };
}

/** Logical lines: a trailing backslash joins the next line. */
function logicalLines(text) {
  const out = [];
  let buf = "";
  let start = 0;
  String(text ?? "")
    .split(/\r?\n/)
    .forEach((raw, i) => {
      if (!buf) start = i + 1;
      if (raw.endsWith("\\")) {
        buf += `${raw.slice(0, -1)} `;
        return;
      }
      out.push({ line: buf + raw, number: start });
      buf = "";
    });
  if (buf) out.push({ line: buf, number: start });
  return out;
}

/**
 * A hash-pinned requirements file: each package pinned with == and at least
 * one sha256. Returns [{ name, key, extras, version, hashes, marker, line }].
 * Throws on an index, an include, an editable, a URL or path, an unpinned or
 * unhashed package, or any other option.
 */
export function parseLockfile(text) {
  const entries = [];
  for (const { line, number } of logicalLines(text)) {
    const content = line.replace(/(^|\s)#.*$/, "").trim();
    if (!content) continue;
    if (content.startsWith("-")) {
      const option = content.split(/[\s=]/, 1)[0];
      if (HARMLESS_OPTIONS.has(option)) continue;
      if (option === "--only-binary" && /^--only-binary[= ]:all:$/.test(content)) continue;
      throw new Error(`line ${number}: ${option} is not allowed in the lockfile; the catalog says where packages come from`);
    }
    const [req, ...options] = content.split(/\s+(?=--)/);
    let parsed;
    try {
      parsed = parseRequirement(req);
    } catch (e) {
      throw new Error(`line ${number}: ${e.message}`);
    }
    const pin = parsed.specs.length === 1 && parsed.specs[0].op === "==" && !parsed.specs[0].wildcard ? parsed.specs[0] : null;
    if (!pin) throw new Error(`line ${number}: ${parsed.name} is not pinned with ==`);
    const hashes = options.map((o) => {
      const m = HASH_RE.exec(o.trim());
      if (!m) throw new Error(`line ${number}: ${o.trim().split(/[\s=]/, 1)[0]} is not allowed in the lockfile`);
      return m[1].toLowerCase();
    });
    if (!hashes.length) throw new Error(`line ${number}: ${parsed.name}==${pin.value} has no sha256`);
    entries.push({
      name: parsed.name,
      key: parsed.key,
      extras: parsed.extras,
      version: pin.value,
      hashes,
      marker: parsed.marker,
      line: number,
    });
  }
  return entries;
}
