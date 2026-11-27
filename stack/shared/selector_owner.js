// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The LLM selector's endpoint is on loopback and takes no key, so any local
// process holding its port would read every prompt and choose each turn's row.
// With AXIS_SELECTOR_UID set (the installer sets it to the account serving the
// port, and production requires it) the gateway asks the selector only while
// every socket listening on that port belongs to that account. A port another
// account holds, nothing listening, or a listener this cannot read, fails the
// call, and the turn falls back to ReadOnly. The port could still change hands
// between this check and the connection.

import { readFileSync } from "node:fs";

const TABLES = ["/proc/net/tcp", "/proc/net/tcp6"];
const LISTEN = "0A";

/** The expected uid, null when unset; throws on a value that is not one. */
export function selectorUid(env = {}) {
  const raw = String(env.AXIS_SELECTOR_UID ?? "").trim();
  if (raw === "") return null;
  if (!/^\d+$/.test(raw)) throw new Error(`AXIS_SELECTOR_UID=${JSON.stringify(raw)} is not a uid`);
  return Number(raw);
}

function portOf(baseUrl) {
  const url = new URL(baseUrl);
  if (url.port) return Number(url.port);
  return url.protocol === "https:" ? 443 : 80;
}

/** The uids owning a socket listening on `port`, from the kernel's TCP tables.
 *  Throws when neither table can be read. */
export function listenerUids(port, { read = (f) => readFileSync(f, "utf8") } = {}) {
  const uids = new Set();
  let readable = 0;
  for (const table of TABLES) {
    let text;
    try {
      text = read(table);
    } catch {
      continue;
    }
    readable += 1;
    for (const line of text.split("\n").slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 8 || cols[3] !== LISTEN) continue;
      if (Number.parseInt(cols[1].split(":").pop(), 16) === port) uids.add(Number(cols[7]));
    }
  }
  if (!readable) throw new Error(`cannot read ${TABLES.join(" or ")} to see who serves the selector`);
  return uids;
}

/** Why the selector at `baseUrl` must not be asked, or null: always null with
 *  AXIS_SELECTOR_UID unset. */
export function selectorOwnerRefusal(env, baseUrl, { read } = {}) {
  const want = selectorUid(env);
  if (want === null) return null;
  const port = portOf(baseUrl);
  const uids = listenerUids(port, read ? { read } : {});
  if (uids.size === 0) return `nothing listens on the selector's port ${port}`;
  const others = [...uids].filter((u) => u !== want);
  if (others.length) return `the selector's port ${port} is held by uid ${others.join(", ")}, not AXIS_SELECTOR_UID=${want}`;
  return null;
}
