// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The integrity check on the vendored DefenseClaw files (defenseclaw/). No
// stack imports, so CI can test it before installing the stack.

import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import path, { join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = fileURLToPath(new URL(".", import.meta.url));

/** `file` as SHA256SUMS names it: relative to `root`, with `/` on every platform. */
export function pinPath(root, file, p = path) {
  return p.relative(root, file).split(p.sep).join("/");
}

/**
 * Problems with the vendored files: a symbolic link, one that differs from defenseclaw/SHA256SUMS
 * (each file as it is at the revision provenance.yaml pins), a file the list
 * does not name, or a fixture whose manifest gives another hash or case count.
 * A corpus edited after vendoring is not DefenseClaw's and is not scored.
 */
export async function vendoredProblems(root = join(HERE, "defenseclaw")) {
  const problems = [];
  const sha = async (rel) => createHash("sha256").update(await readFile(join(root, rel))).digest("hex");
  const listed = new Map();
  for (const line of (await readFile(join(root, "SHA256SUMS"), "utf8")).split("\n").filter(Boolean)) {
    const m = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
    if (!m) problems.push(`SHA256SUMS: cannot read "${line}"`);
    else listed.set(m[2], m[1]);
  }
  const entries = await readdir(root, { recursive: true, withFileTypes: true });
  // A link is followed when the corpus is read, so it could bring in cases no
  // hash covers.
  for (const e of entries.filter((x) => x.isSymbolicLink())) problems.push(`${pinPath(root, join(e.parentPath, e.name))} is a symbolic link`);
  const present = entries
    .filter((e) => e.isFile())
    .map((e) => pinPath(root, join(e.parentPath, e.name)))
    .filter((rel) => rel !== "SHA256SUMS" && rel !== "provenance.yaml");
  for (const rel of present) if (!listed.has(rel)) problems.push(`${rel} is not in SHA256SUMS`);
  for (const [rel, want] of listed) {
    if (!present.includes(rel)) problems.push(`${rel} is in SHA256SUMS and missing`);
    else if ((await sha(rel)) !== want) problems.push(`${rel} differs from SHA256SUMS`);
  }
  for (const rel of present.filter((r) => r.startsWith("fixtures/") && r.endsWith(".manifest.json"))) {
    const manifest = JSON.parse(await readFile(join(root, rel), "utf8"));
    const data = rel.replace(/\.manifest\.json$/, ".jsonl");
    if (!present.includes(data)) continue;
    const rows = (await readFile(join(root, data), "utf8")).split("\n").filter((l) => l.trim() && !l.startsWith("//")).length;
    if (manifest.output_sha256 && manifest.output_sha256 !== (await sha(data))) problems.push(`${data} differs from its manifest's output_sha256`);
    if (Number.isInteger(manifest.cases) && manifest.cases !== rows) problems.push(`${data} has ${rows} cases, its manifest says ${manifest.cases}`);
  }
  return problems;
}
