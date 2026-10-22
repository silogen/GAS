// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Authority feed for a citing lease. One OSV-format JSON file.
// The only trigger is a present, non-empty `withdrawn` field.
// `modified`, `details`, and CVSS are not consulted.
// Missing or invalid JSON is fail-closed (treat as revoke).
// Unset AXIS_AUTHORITY_FEED is a no-op (make act1 stays green).

import { readFileSync } from "node:fs";

export const AUTHORITY_FEED_BLOCK_REASON = "authority_feed_withdrawn";

/**
 * @param {object | null | undefined} advisory
 * @returns {boolean}
 */
export function shouldRevoke(advisory) {
  if (advisory == null || typeof advisory !== "object" || Array.isArray(advisory)) {
    return true;
  }
  const withdrawn = advisory.withdrawn;
  if (withdrawn == null) return false;
  if (typeof withdrawn === "string" && withdrawn.trim() === "") return false;
  return true;
}

/**
 * @param {string} filePath
 * @returns {{
 *   ok: boolean,
 *   shouldRevoke: boolean,
 *   advisory: object | null,
 *   withdrawn: unknown,
 *   error: string | null,
 * }}
 */
export function readAuthorityFeed(filePath) {
  let raw;
  try {
    raw = readFileSync(filePath, "utf8");
  } catch (err) {
    const error = err && err.code === "ENOENT" ? "missing" : "unreadable";
    return {
      ok: false,
      shouldRevoke: true,
      advisory: null,
      withdrawn: null,
      error,
    };
  }

  let advisory;
  try {
    advisory = JSON.parse(raw);
  } catch {
    return {
      ok: false,
      shouldRevoke: true,
      advisory: null,
      withdrawn: null,
      error: "invalid_json",
    };
  }

  if (advisory == null || typeof advisory !== "object" || Array.isArray(advisory)) {
    return {
      ok: false,
      shouldRevoke: true,
      advisory: null,
      withdrawn: null,
      error: "invalid_json",
    };
  }

  return {
    ok: true,
    shouldRevoke: shouldRevoke(advisory),
    advisory,
    withdrawn: advisory.withdrawn ?? null,
    error: null,
  };
}

/**
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {{
 *   checked: boolean,
 *   ok: boolean,
 *   shouldRevoke: boolean,
 *   path: string | null,
 *   advisory: object | null,
 *   withdrawn: unknown,
 *   error: string | null,
 * }}
 */
export function inspectAuthorityFeed(env = process.env) {
  const filePath = env?.AXIS_AUTHORITY_FEED;
  if (filePath == null || String(filePath).trim() === "") {
    return {
      checked: false,
      ok: true,
      shouldRevoke: false,
      path: null,
      advisory: null,
      withdrawn: null,
      error: null,
    };
  }
  const read = readAuthorityFeed(String(filePath));
  return { checked: true, path: String(filePath), ...read };
}
