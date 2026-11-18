// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// H0.1: agreed policy/gateway digest vs the files we actually load.
// Not D0 (Bash door). Not M5 merkle. Not SNP. Hardware may later quote
// this same digest into PCR 16; the chip does not mint lease_id.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";

export const POLICY_DIGEST_PCR = 16;

export function canonicalPolicyBytes(buf) {
  return Buffer.from(Buffer.from(buf).toString("utf8").replace(/\r\n/g, "\n").replace(/\r/g, "\n"));
}

export function digestFile(path) {
  return digestBytes(readFileSync(path));
}

/** digestFile of bytes already read, so a caller can check and parse the same read. */
export function digestBytes(bytes) {
  return `sha256:${createHash("sha256").update(canonicalPolicyBytes(bytes)).digest("hex")}`;
}

/** The sha256:<hex> line of a .digest pin file, or null when it has none. */
export function pinnedDigest(pinPath) {
  if (!existsSync(pinPath)) return null;
  return (
    readFileSync(pinPath, "utf8")
      .split("\n")
      .map((l) => l.trim())
      .find((l) => /^sha256:[0-9a-f]{64}$/.test(l)) || null
  );
}

/** digestFile of a file holding `text`. */
export function digestText(text) {
  const buf = canonicalPolicyBytes(Buffer.from(String(text), "utf8"));
  return `sha256:${createHash("sha256").update(buf).digest("hex")}`;
}

export function normalizeDigest(value) {
  const s = String(value || "").trim().toLowerCase();
  if (!s) return "";
  if (s.startsWith("sha256:")) return s;
  if (/^[0-9a-f]{64}$/.test(s)) return `sha256:${s}`;
  return s;
}

export function digestsMatch(actual, expected) {
  const a = normalizeDigest(actual);
  const b = normalizeDigest(expected);
  return Boolean(a) && Boolean(b) && a === b;
}

/**
 * Production: missing expected digest is skipped (silent hole), same shape as D0.
 * Mismatch aborts even if ATTESTATION_CHOKEPOINT=verified.
 */
export function productionAbortIfDigestMismatch({
  actualDigest,
  expectedDigest,
  required = false,
}) {
  const expected = normalizeDigest(expectedDigest);
  const actual = normalizeDigest(actualDigest);
  if (!expected) {
    return {
      abort: required,
      match: false,
      reason: "skipped",
      actual,
      expected: "",
    };
  }
  if (!actual) {
    return { abort: true, match: false, reason: "unavailable", actual: "", expected };
  }
  if (actual !== expected) {
    return { abort: true, match: false, reason: "mismatch", actual, expected };
  }
  return { abort: false, match: true, reason: "ok", actual, expected };
}
