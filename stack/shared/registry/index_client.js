// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A PEP 691 JSON index, read through the registry fetcher: a project's files
// with their sha256 (a file without one is never taken), and a wheel's
// published METADATA (PEP 658), checked against its hash.

import { refuse } from "./refusal.js";
import { normalizeName } from "./requirements.js";
import { parseMetadata } from "./wheel.js";

export const INDEX_JSON = "application/vnd.pypi.simple.v1+json";
const MAX_PAGE = 16 * 1024 * 1024;
const MAX_METADATA = 1024 * 1024;
const SHA256 = /^[0-9a-f]{64}$/i;

export function createIndexClient({ index, fetcher, timeoutMs = 60_000 }) {
  const pages = new Map();

  async function files(name) {
    const key = normalizeName(name);
    if (pages.has(key)) return pages.get(key);
    let got;
    try {
      got = await fetcher.get(new URL(`${key}/`, index).href, { accept: INDEX_JSON, maxBytes: MAX_PAGE, timeoutMs });
    } catch (e) {
      if (e.reason === "http_status" && e.detail?.status === 404) throw refuse("unknown_package", `${name} is not on ${index}`);
      throw e;
    }
    let page;
    try {
      page = JSON.parse(got.body.toString("utf8"));
    } catch {
      throw refuse("index_not_json", `the index's page for ${key} is not JSON`);
    }
    const api = String(page?.meta?.["api-version"] ?? "");
    if (!/^1(\.|$)/.test(api)) throw refuse("index_api_version", `the index speaks API ${api || "(none given)"}, not 1.x`);
    if (!Array.isArray(page.files)) throw refuse("index_not_json", `the index's page for ${key} lists no files`);
    const out = [];
    for (const f of page.files) {
      const sha256 = typeof f?.hashes?.sha256 === "string" && SHA256.test(f.hashes.sha256) ? f.hashes.sha256.toLowerCase() : null;
      if (typeof f?.filename !== "string" || typeof f.url !== "string" || !sha256) continue;
      const meta = f["core-metadata"] ?? f["dist-info-metadata"] ?? false;
      out.push({
        filename: f.filename,
        url: new URL(f.url, got.url).href,
        sha256,
        requiresPython: typeof f["requires-python"] === "string" ? f["requires-python"] : "",
        yanked: Boolean(f.yanked),
        coreMetadata: meta ? { sha256: SHA256.test(meta?.sha256 ?? "") ? meta.sha256.toLowerCase() : null } : null,
        size: Number.isSafeInteger(f.size) ? f.size : null,
      });
    }
    pages.set(key, out);
    return out;
  }

  async function metadata(file) {
    if (!file.coreMetadata) {
      throw refuse("metadata_unavailable", `${file.filename} has no published metadata, and no file is fetched before the receipt; a hash-pinned lockfile needs none`);
    }
    const u = new URL(file.url);
    u.hash = "";
    u.pathname += ".metadata";
    const { body } = await fetcher.get(u.href, { maxBytes: MAX_METADATA, timeoutMs, sha256: file.coreMetadata.sha256 });
    return parseMetadata(body.toString("utf8"));
  }

  return { files, metadata };
}
