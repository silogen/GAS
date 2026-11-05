// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Who is on the other end of a unix socket, as the kernel says (SO_PEERCRED).
// Node cannot read it, so peercred.c reads it from its stdin, the accepted
// connection, and prints `uid gid pid`. The sandbox helper reads the same
// thing in Rust; the mail applier's confirm socket and the gateway's session
// door read it here. The answer is the peer as of its connect(): a process
// that inherits or is handed the connection speaks as whoever opened it.

import { execFileSync } from "node:child_process";
import { chmodSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const PEERCRED_SRC = join(dirname(fileURLToPath(import.meta.url)), "peercred.c");

/** Builds the helper at `outPath`, with the file applier's hardening. Throws without a C compiler. */
export function compilePeercred(outPath) {
  execFileSync(
    "cc",
    [
      "-O2",
      "-std=c11",
      "-U_FORTIFY_SOURCE",
      "-D_FORTIFY_SOURCE=2",
      "-fstack-protector-strong",
      "-fPIE",
      "-pie",
      "-Wl,-z,relro,-z,now",
      "-o",
      String(outPath),
      PEERCRED_SRC,
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  try {
    chmodSync(outPath, 0o700);
  } catch {
    /* */
  }
  return String(outPath);
}

/**
 * The helper to use: GAS_PEERCRED_BIN when set (the installed services build
 * it as root, so the gateway's account needs no compiler), else one built in
 * `dir`, a directory only this account can write.
 */
export function peercredHelper(env = process.env, dir) {
  const pinned = String(env.GAS_PEERCRED_BIN || "").trim();
  if (pinned) {
    if (!existsSync(pinned)) throw new Error(`GAS_PEERCRED_BIN ${pinned} does not exist`);
    return pinned;
  }
  if (!dir) throw new Error("no GAS_PEERCRED_BIN and no directory to build peercred in");
  return compilePeercred(join(dir, "peercred"));
}

/**
 * The peer of an accepted unix connection: { uid, gid, pid }. Off Linux, or
 * without a helper, { skipped: true, uid: null, pid: null }; null when the
 * kernel's answer could not be read. Neither is ever a match for a uid.
 */
export function readPeerCred(socket, bin) {
  if (process.platform !== "linux" || !bin) return { skipped: true, uid: null, pid: null };
  const fd = Number.isInteger(socket?._handle?.fd) ? socket._handle.fd : socket?.fd;
  if (!Number.isInteger(fd) || fd < 0) return null;
  try {
    const out = execFileSync(bin, {
      encoding: "utf8",
      stdio: [fd, "pipe", "pipe"],
      timeout: 2000,
    });
    const [uid, gid, pid] = String(out || "")
      .trim()
      .split(/\s+/)
      .map((n) => Number(n));
    if (!Number.isInteger(uid) || !Number.isInteger(pid)) return null;
    return { uid, gid, pid };
  } catch {
    return null;
  }
}
