// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The native file tools' baseline (GAS_NATIVE_FILE_TOOLS=staged): the files
// Claude Code writes for itself in the project, which the commit takes as the
// view's own and never applies (gateway/tool_plane/native_commit.js). Every
// other change the commit cannot justify fails the session, so this list is
// what slowly erodes that rule, and it is kept as policy: a file beside the
// catalog, owned by the catalog's owner (its `source` must be the catalog's),
// pinned by a sibling .digest as the catalog is, which production requires.
// Each entry is a path GAS never syncs (shared/refused_paths.js), so it can
// never reach the lease or the checkout either way, and says why it is there.

import { readFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";

import { digestFile, pinnedDigest, productionAbortIfDigestMismatch } from "./policy_digest.js";
import { isRefusedFile, isRefusedPath } from "./refused_paths.js";

export const NATIVE_BASELINE_SCHEMA = "gas.native-baseline/v1";

/** The baseline beside `catalogPath`: `x.catalog.json` has `x.native-baseline.json`. */
export function nativeBaselinePath(catalogPath) {
  const path = String(catalogPath || "");
  return /\.catalog\.json$/i.test(path) ? path.replace(/\.catalog\.json$/i, ".native-baseline.json") : join(dirname(path), "native-baseline.json");
}

/**
 * The baseline's paths, or a throw naming what is wrong with it.
 * @param {unknown} doc  the parsed file
 * @param {{ catalogSource?: string }} [options]  the catalog's `source`, its owner
 * @returns {readonly string[]}
 */
export function parseNativeBaseline(doc, { catalogSource } = {}) {
  const wrong = (why) => new Error(`the native baseline ${why}`);
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw wrong("must be a JSON object");
  if (doc.schema !== NATIVE_BASELINE_SCHEMA) throw wrong(`must have schema ${NATIVE_BASELINE_SCHEMA}`);
  const extra = Object.keys(doc).filter((key) => !["schema", "source", "note", "entries"].includes(key));
  if (extra.length) throw wrong(`has fields it may not: ${extra.join(", ")}`);
  if (typeof doc.source !== "string" || !doc.source.trim()) throw wrong("names no source, its owner");
  if (catalogSource !== undefined && doc.source !== catalogSource) {
    throw wrong(`is ${doc.source}'s, not the catalog's (${catalogSource}): it is the catalog owner's to keep`);
  }
  if (!Array.isArray(doc.entries)) throw wrong("must list its entries");
  const paths = [];
  for (const entry of doc.entries) {
    const keys = entry && typeof entry === "object" && !Array.isArray(entry) ? Object.keys(entry) : null;
    if (!keys || keys.some((key) => key !== "path" && key !== "why")) throw wrong("has an entry that is not { path, why }");
    const { path, why } = entry;
    if (typeof path !== "string" || !path || path.startsWith("/") || posix.normalize(path) !== path || path.split("/").includes("..")) {
      throw wrong(`has an entry whose path is not a plain path relative to the project: ${JSON.stringify(path)}`);
    }
    if (typeof why !== "string" || !why.trim()) throw wrong(`entry ${path} does not say why it is there`);
    if (!isRefusedPath(path) && !isRefusedFile(path)) {
      throw wrong(`entry ${path} is a path GAS syncs, so taking it as the harness's own would keep it from a commit it must pass: only a path GAS never syncs can be in the baseline`);
    }
    if (paths.includes(path)) throw wrong(`names ${path} twice`);
    paths.push(path);
  }
  return Object.freeze(paths);
}

/**
 * Loads the baseline at `path`, its pin (`x.native-baseline.digest`, as the
 * catalog's) checked first: a pin there must match, and `required` needs one.
 * @returns {{ path: string, entries: readonly string[], digest: string }}
 */
export function loadNativeBaseline(path, { catalogSource, required = false } = {}) {
  const digest = digestFile(path);
  const expected = pinnedDigest(path.replace(/\.json$/i, ".digest")) ?? "";
  const pin = productionAbortIfDigestMismatch({ actualDigest: digest, expectedDigest: expected, required: required || Boolean(expected) });
  if (pin.abort) throw new Error(`native baseline pin ${pin.reason} actual=${pin.actual || "none"} expected=${pin.expected || "empty"} (${path})`);
  const entries = parseNativeBaseline(JSON.parse(readFileSync(path, "utf8")), { catalogSource });
  return { path, entries, digest };
}
