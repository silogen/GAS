// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The versions of the rules a call runs under, beside the authority it holds.
//
// A lease's stamp says what it may ask for (shared/authority_epoch.js); these
// files say under which rules what it asks runs: the AXIS policy of each
// envelope, the AXIS capability definitions, the lease limits and the AMD
// admission rules. They are read on every call, so an edit takes effect at
// once without a lease changing, and lease_epoch does not move. The ledger's
// writer records each change instead (axis.policy.changed: the file, its
// version before and now), once when it first sees it and once at its start
// against the last versions the ledger recorded, so a call that ran
// differently on the same lease can be explained by the versions between.
//
// rulesDigest is what the gateway and the broker compare, so they enforce
// the same admission rules: a digest of the rules file's bytes as read.

import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";

import { DEFAULT_RULES } from "./admission/factory.js";
import { capabilitiesPath } from "./axis_capabilities.js";
import { ENVELOPE, policyDir, policyPathForEnvelope } from "./envelope_policy.js";
import { leaseLimitsPath } from "./lease_limits.js";
import { digestFile } from "./policy_digest.js";

/** The admission rules file this process's env names. */
export function rulesPathFromEnv(env = process.env) {
  return String(env.ADMISSION_RULES || "").trim() || DEFAULT_RULES;
}

/** A digest of the admission rules file's bytes, or null when it cannot be read. */
export function rulesDigest(path) {
  try {
    return `sha256:${createHash("sha256").update(readFileSync(path, "utf8")).digest("hex")}`;
  } catch {
    return null;
  }
}

/** The policy files, by the name an axis.policy.changed event gives them.
 *  An envelope that runs under another's policy (WriteCapable) is not listed again. */
export function policyFiles(env = process.env) {
  const dir = policyDir(env);
  const byPath = new Map();
  for (const e of Object.values(ENVELOPE)) {
    const path = policyPathForEnvelope(e, env);
    if (!byPath.has(path)) byPath.set(path, `policy:${e}`);
  }
  const files = [...byPath].map(([path, name]) => [name, path]);
  files.push(["axis_capabilities", capabilitiesPath(dir)], ["lease_limits", leaseLimitsPath(dir)], ["admission_rules", rulesPathFromEnv(env)]);
  return files;
}

function versionOf(name, path) {
  if (name === "admission_rules") return rulesDigest(path) ?? "unreadable";
  try {
    return digestFile(path);
  } catch (e) {
    return `unreadable:${e?.code || "error"}`;
  }
}

/**
 * The writer's view of the policy files. `check()` returns { versions,
 * changed }: each file's version now, and the files whose version differs
 * from the last accepted (at first `since`, the versions the ledger last
 * recorded; {} for none, so every file is new), each { file, from, to }.
 * `accept(versions)` records them as seen, once they are written down. A
 * file is read again only when its size or mtime moved.
 */
export function policyTracker(env = process.env, { since = null } = {}) {
  const files = policyFiles(env);
  const seen = new Map();
  let last = since && typeof since === "object" ? { ...since } : null;
  const stamp = (path) => {
    try {
      const s = statSync(path);
      return `${s.size}:${s.mtimeMs}`;
    } catch {
      return "absent";
    }
  };
  return {
    check() {
      const versions = {};
      for (const [name, path] of files) {
        const key = stamp(path);
        const cached = seen.get(name);
        if (cached?.key === key) {
          versions[name] = cached.version;
        } else {
          versions[name] = versionOf(name, path);
          seen.set(name, { key, version: versions[name] });
        }
      }
      const changed = last
        ? Object.keys(versions)
            .filter((f) => last[f] !== versions[f])
            .map((f) => ({ file: f, from: last[f] ?? null, to: versions[f] }))
        : [];
      return { versions, changed };
    },
    accept(versions) {
      last = { ...versions };
    },
  };
}
