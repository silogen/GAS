// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Downloads wait here, on the host, until they are checked: the file's
// sha256 (or, for an npm tarball, the sha512 its lockfile records), what a wheel holds (no path outside its directory; a .pth file is
// amber unless the catalog allows it for that package; its METADATA is the
// one the resolver read), and the screening stage, a pass-through until
// artifact screening exists. Checked files are kept in a cache keyed by
// their sha256, and verdicts by sha256 and rules version, so a later session
// neither fetches nor screens the same file again until the rules change. A
// cached file is hashed again each time it is taken: the installer runs from
// it, before pip's own hash check.
// Nothing here reaches the sandbox until deliver() copies it into the turn
// lease's inbox.

import { createHash, randomUUID } from "node:crypto";
import { copyFileSync, createReadStream, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { compareVersions, parseVersion } from "./pep440.js";
import { refuse } from "./refusal.js";
import { normalizeName } from "./requirements.js";
import { inspectWheel } from "./wheel.js";

export const PASS_THROUGH = Object.freeze({ rules: "pass-through-1", screen: async () => ({ verdict: "pass", reasons: [] }) });
const VERDICTS = new Set(["pass", "hold", "refuse"]);
const SAFE_NAME = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;

/** The size and time limits for one package: the catalog's default, or its own. */
export function limitsFor(registry, key) {
  return registry.limits.packages[key] ?? { max_bytes: registry.limits.max_bytes, timeout_ms: registry.limits.timeout_ms };
}

const sameList = (a, b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

/** What a file is kept under: its sha256 (hex), or `sha512-<hex>` for a file pinned by sha512 (base64, as npm records it). */
export function fileKey(file) {
  if (/^[0-9a-f]{64}$/.test(file?.sha256 ?? "")) return file.sha256;
  if (typeof file?.sha512 === "string" && /^[A-Za-z0-9+/]{86}==$/.test(file.sha512)) return `sha512-${Buffer.from(file.sha512, "base64").toString("hex")}`;
  return null;
}

/** The key a file on disk would be kept under, hashed the way `key` was. */
async function keyOfFile(path, key) {
  const sha512 = key.startsWith("sha512-");
  const hash = createHash(sha512 ? "sha512" : "sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return sha512 ? `sha512-${hash.digest("hex")}` : hash.digest("hex");
}

export function createQuarantine({ root, fetcher, screening = PASS_THROUGH }) {
  const dirs = { incoming: join(root, "incoming"), cache: join(root, "cache"), verdicts: join(root, "verdicts") };
  for (const d of Object.values(dirs)) mkdirSync(d, { recursive: true, mode: 0o700 });

  async function verdictFor(pkg, path, facts) {
    const file = join(dirs.verdicts, `${fileKey(pkg.file)}.${screening.rules}.json`);
    if (existsSync(file)) {
      try {
        const kept = JSON.parse(readFileSync(file, "utf8"));
        if (VERDICTS.has(kept.verdict)) return { ...kept, cached: true };
      } catch {
        // screened again below
      }
    }
    const v = await screening.screen({ pkg, path, facts });
    const verdict = VERDICTS.has(v?.verdict) ? v.verdict : "refuse";
    const record = { ...(pkg.file.sha256 ? { sha256: pkg.file.sha256 } : { sha512: pkg.file.sha512 }), rules: screening.rules, verdict, reasons: v?.reasons ?? [], at: Date.now() / 1000 };
    writeFileSync(file, `${JSON.stringify(record)}\n`, { mode: 0o600 });
    return { ...record, cached: false };
  }

  /**
   * Fetches `pkg` (a resolved package) into the cache unless it is there,
   * then checks it. Returns the package with { path, fetched, facts,
   * verdict, findings }, where findings are amber reasons for the approver.
   * Throws a refusal for anything red.
   */
  async function admit(pkg, { registry, limits = limitsFor(registry, pkg.key) }) {
    const { filename, url } = pkg.file;
    const key = fileKey(pkg.file);
    if (!key || !SAFE_NAME.test(filename)) throw refuse("bad_file_name", `not a file the hop takes: ${filename}`);
    const cached = join(dirs.cache, key, filename);
    let fetched = false;
    if (!existsSync(cached)) {
      const incoming = join(dirs.incoming, `${key}.${randomUUID()}`);
      const check = pkg.file.sha256 ? { sha256: pkg.file.sha256 } : { sha512: pkg.file.sha512 };
      await fetcher.get(url, { toFile: incoming, ...check, maxBytes: limits.max_bytes, timeoutMs: limits.timeout_ms });
      mkdirSync(join(dirs.cache, key), { recursive: true, mode: 0o700 });
      renameSync(incoming, cached);
      fetched = true;
    } else if ((await keyOfFile(cached, key)) !== key) {
      renameSync(cached, join(dirs.incoming, `${key}.changed.${randomUUID()}`));
      throw refuse("cache_mismatch", `${filename} in the cache is not the file its ${pkg.file.sha256 ? "sha256" : "sha512"} names, so nothing is delivered; it is set aside, and the next install fetches it again`);
    }
    const findings = [];
    let facts = null;
    if (pkg.kind === "wheel") {
      try {
        facts = inspectWheel(cached);
      } catch (e) {
        throw refuse("not_a_wheel", `${filename} is not a readable wheel: ${e.message}`);
      }
      if (facts.unsafe.length) throw refuse("unsafe_path", `${filename} writes outside its own directory: ${facts.unsafe.slice(0, 3).join(", ")}`);
      const mv = parseVersion(facts.metadata.version ?? "");
      const pv = parseVersion(pkg.version);
      if (normalizeName(facts.metadata.name ?? "") !== pkg.key || !mv || !pv || compareVersions(mv, pv) !== 0) {
        throw refuse("metadata_mismatch", `${filename}'s METADATA names ${facts.metadata.name} ${facts.metadata.version}`);
      }
      if (Array.isArray(pkg.requiresDist) && !sameList(pkg.requiresDist, facts.metadata.requiresDist)) {
        throw refuse("metadata_mismatch", `${filename}'s own METADATA lists other dependencies than its published metadata`);
      }
      if (facts.pth.length && !registry.allow_pth.includes(pkg.key)) {
        findings.push(`installs ${facts.pth.join(", ")}, which Python runs on every start`);
      }
    }
    const verdict = await verdictFor(pkg, cached, facts);
    if (verdict.verdict === "refuse") throw refuse("screened_out", `${filename}: ${verdict.reasons.join("; ") || "refused by the screening stage"}`);
    if (verdict.verdict === "hold") findings.push(verdict.reasons.join("; ") || "held by the screening stage");
    return { ...pkg, path: cached, fetched, facts, verdict, findings };
  }

  /**
   * Copies admitted packages and the installer into `dropDir` (in the turn
   * lease's inbox), with the requirements file the install takes: each
   * package pinned to its version and sha256. Returns what was delivered.
   */
  function deliver(admitted, installer, dropDir) {
    mkdirSync(dropDir, { recursive: true, mode: 0o700 });
    for (const p of [...admitted, installer]) copyFileSync(p.path, join(dropDir, p.file.filename));
    const lines = admitted.map((p) => `${p.name}==${p.version} --hash=sha256:${p.file.sha256}`);
    writeFileSync(join(dropDir, "requirements.txt"), `${lines.join("\n")}\n`, { mode: 0o600 });
    return admitted.map((p) => ({ name: p.name, version: p.version, filename: p.file.filename, sha256: p.file.sha256 }));
  }

  return { admit, deliver, dirs };
}
