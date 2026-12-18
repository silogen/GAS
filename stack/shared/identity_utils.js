// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Shared identity utilities used by both the tool plane (gateway/tool_plane)
// and the inference plane (gateway/inference_plane).
//
// Kept here so security-adjacent fallback logic — OS user resolution, hostname
// sanitisation, session-id minting — lives in exactly one place. Each plane
// passes its own env-var key list to resolveUser(); everything else is shared.

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { hostname, userInfo } from "node:os";
import { randomUUID } from "node:crypto";

/** Resolve the OS login username. Returns "" if the call fails or yields an
 *  empty value (some restricted containers, numeric UIDs, etc.) */
export function osUser() {
  try {
    const name = userInfo().username;
    return name && name.trim() ? name.trim() : "";
  } catch {
    return "";
  }
}

/** Safe hostname lookup — returns "localhost" on any failure. */
export function hostnameSafe() {
  try {
    return hostname();
  } catch {
    return "localhost";
  }
}

/** Mint or honour a session id.
 *  @param {string|undefined} envSession  injected id (trimmed)
 *  @param {string}           prefix      e.g. "cc" or "lp"
 */
export function makeSessionId(envSession, prefix) {
  if (envSession && envSession.trim()) return envSession.trim();
  return `${prefix}-${randomUUID()}`;
}

/** The user database's line for a uid (a number) or an account name. */
function passwdLine(key) {
  try {
    return execFileSync("getent", ["passwd", String(key)], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 2000,
    });
  } catch {
    const field = typeof key === "number" ? 2 : 0;
    try {
      return readFileSync("/etc/passwd", "utf8").split("\n").find((l) => l.split(":")[field] === String(key)) ?? "";
    } catch {
      return "";
    }
  }
}

/** The account a uid names in the system's user database (getent, so
 *  directory accounts resolve too, else /etc/passwd): { name, uid, gid,
 *  home, shell }, or null when there is none. */
export function accountForUid(uid, { lookup = passwdLine } = {}) {
  if (!Number.isInteger(uid) || uid < 0) return null;
  const f = String(lookup(uid) || "").trim().split("\n")[0].split(":");
  if (f.length < 7 || !f[0] || Number(f[2]) !== uid) return null;
  return { name: f[0], uid, gid: Number(f[3]), home: f[5], shell: f[6] };
}

/** The home directory of the account `name` in the system's user database,
 *  or null when there is no such account. */
export function homeOfAccount(name, { lookup = passwdLine } = {}) {
  if (typeof name !== "string" || !name) return null;
  const f = String(lookup(name) || "").trim().split("\n")[0].split(":");
  return f.length >= 7 && f[0] === name && f[5] ? f[5] : null;
}

/** Resolve the acting user and WHERE it came from.
 *
 *  This is a deskside, single-machine, no-auth box. The honest principal is
 *  the OS user who launched the agent (machine login already authenticated the
 *  human). Resolution order — and its provenance:
 *    - `env`     an explicit value in one of `envVarKeys` (asserted by launcher)
 *    - `os`      the resolved OS login user (default on a deskside box)
 *    - `unknown` neither was resolvable
 *
 *  A fourth source is not resolved here: `kernel`, the uid of whoever started
 *  the session through the gateway's session door, read with SO_PEERCRED
 *  (gateway/session_door.js). Only that one is verified.
 *
 *  `user_source` keeps the telemetry honest and gives a clean upgrade path:
 *  when real auth arrives the launcher sets source="sso"; the field stays. */
export function resolveUser(envVarKeys, env = process.env) {
  for (const key of envVarKeys) {
    const val = (env[key] || "").trim();
    if (val) return { user: val, source: "env" };
  }
  const os = osUser();
  if (os) return { user: os, source: "os" };
  return { user: "unknown", source: "unknown" };
}
