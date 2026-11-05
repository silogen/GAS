// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a publish may not carry. A publish grant pins where the frozen bytes go
// and which commit they become; this decides whether they may go at all. It
// reads the bytes themselves: at export, before they are frozen, and again on
// the frozen copy before the push's grant is minted (shared/publish.js).
//
// Deterministic on purpose. The same bytes get the same verdict whatever they
// say about themselves, every byte is read, and no model or outside service is
// asked. A binary file is read as bytes, so the ASCII shapes are found in it too.
//
// Refused: a provider key or a private-key header (credential_shapes.js), a
// password in a URL, a random-looking value assigned to a name that ends in a
// secret word (API_KEY=…, "client_secret": …, password: …), and a file whose
// name or directory says it holds secrets (.env, id_ed25519, *.p12, .aws/, …).
// Not caught: an encoded, compressed, encrypted or split secret, a short or
// dictionary password, or a secret with none of these shapes.
//
// A finding names the rule, the path and the line, never the match: findings
// go into the ledger, which is copied to Splunk.

import { posix } from "node:path";

import { PRIVATE_KEY_HEADER, PROVIDER_KEY_SHAPES } from "./credential_shapes.js";

export const PUBLISH_SCAN_VERSION = "gas-publish-scan/1";

export const SCAN_RULE = Object.freeze({
  privateKey: "private_key",
  urlPassword: "url_password",
  secretAssignment: "secret_assignment",
  secretFile: "secret_file",
  tooLarge: "too_large",
});

/** GitHub refuses a file over 100 MiB; a file too large to scan is not published either. */
export const MAX_SCAN_BYTES = 100 * 1024 * 1024;
/** Findings kept per scan. `findings_total` still counts them all. */
export const MAX_FINDINGS = 32;

const SECRET_DIRS = new Set([".ssh", ".aws", ".gnupg", ".kube"]);
const SECRET_NAMES = new Set([".env", ".envrc", ".git-credentials", ".netrc", "_netrc", ".pgpass", "credentials.json"]);
const SECRET_EXTENSIONS = new Set([".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk"]);
const SSH_KEY_FILE = /^id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?$/;
const ENV_TEMPLATE = /\.(?:example|sample|template|dist|defaults)$/;

const URL_PASSWORD = /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@'"]+:([^\s/@'"]+)@/gi;
// The name may be dotted or quoted (self.api_key, "apiKey"); the value runs
// unquoted to the first character a token does not use, on the same line.
const ASSIGNMENT = /([A-Za-z_][A-Za-z0-9_.-]{0,63})["']?[ \t]*(?::=|=>|=|:)[ \t]*["'`]?([A-Za-z0-9+/=_.~-]{20,})/g;
const SECRET_NAME_END =
  /(?:secret|secret[_-]?key|secret[_-]?key[_-]?base|token|password|passwd|pwd|pass|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?key|signing[_-]?key|encryption[_-]?key|credentials?)$/i;
const PLACEHOLDER = /example|sample|dummy|fake|placeholder|changeme|redacted|your|test|xxxx/i;

/** Whether a frozen path's name or directory says it holds secrets. */
export function isSecretFile(relPath) {
  const parts = String(relPath || "").toLowerCase().split("/").filter(Boolean);
  const base = parts.pop();
  if (!base) return false;
  if (parts.some((dir) => SECRET_DIRS.has(dir))) return true;
  if (base === "config.json" && parts[parts.length - 1] === ".docker") return true;
  if (SECRET_NAMES.has(base) || SSH_KEY_FILE.test(base)) return true;
  if (base.startsWith(".env.") && !ENV_TEMPLATE.test(base)) return true;
  return SECRET_EXTENSIONS.has(posix.extname(base));
}

function entropyBits(s) {
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let bits = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** Long enough, letters and digits both, not a placeholder, and nearly as
 *  varied as a string that long can be (at most 3.5 bits a character asked). */
function looksRandom(value, minLength) {
  const v = String(value || "");
  if (v.length < minLength || !/[0-9]/.test(v) || !/[A-Za-z]/.test(v) || PLACEHOLDER.test(v)) return false;
  return entropyBits(v) >= Math.min(3.5, Math.log2(v.length) - 0.5);
}

function lineIndex(text) {
  const starts = [0];
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
  return (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

/** Findings for one file: its path, then every byte of it. */
export function scanFile(relPath, bytes, { maxBytes = MAX_SCAN_BYTES } = {}) {
  const path = String(relPath || "");
  const found = new Map();
  const add = (rule, line = null) => {
    const key = `${rule}\u0000${line}`;
    if (!found.has(key)) found.set(key, { rule, path, line });
  };
  if (isSecretFile(path)) add(SCAN_RULE.secretFile);
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes ?? "");
  if (buf.length > maxBytes) {
    add(SCAN_RULE.tooLarge);
  } else {
    const text = buf.toString("latin1");
    const lineOf = lineIndex(text);
    for (const m of text.matchAll(PRIVATE_KEY_HEADER)) add(SCAN_RULE.privateKey, lineOf(m.index));
    for (const shape of PROVIDER_KEY_SHAPES) {
      for (const m of text.matchAll(shape.re)) add(shape.id, lineOf(m.index));
    }
    for (const m of text.matchAll(URL_PASSWORD)) {
      if (looksRandom(m[1], 10)) add(SCAN_RULE.urlPassword, lineOf(m.index));
    }
    for (const m of text.matchAll(ASSIGNMENT)) {
      if (SECRET_NAME_END.test(m[1]) && looksRandom(m[2], 20)) add(SCAN_RULE.secretAssignment, lineOf(m.index));
    }
  }
  return [...found.values()].sort((a, b) => (a.line ?? 0) - (b.line ?? 0) || a.rule.localeCompare(b.rule));
}

/** One verdict over every file of a publish, in the shape the ledger records
 *  as `publish_scan` on axis.toolcall. */
export function scanPublish(files, options = {}) {
  const list = Array.isArray(files) ? files : [];
  const findings = list.flatMap((f) => scanFile(f.path, f.bytes, options));
  return {
    version: PUBLISH_SCAN_VERSION,
    files: list.length,
    findings: findings.slice(0, MAX_FINDINGS),
    findings_total: findings.length,
  };
}

/** Where the findings are, for the agent. Rule ids stay in the ledger: naming
 *  them to the agent tells an injection which shape to avoid. */
export function describeFindings(scan) {
  const where = [];
  for (const f of scan?.findings || []) {
    const at = f.line ? `${f.path} line ${f.line}` : f.path;
    if (!where.includes(at)) where.push(at);
  }
  const more = (scan?.findings_total || 0) - (scan?.findings?.length || 0);
  return more > 0 ? `${where.join(", ")} and ${more} more` : where.join(", ");
}
