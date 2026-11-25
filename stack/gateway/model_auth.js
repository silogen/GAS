// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Who may drive a gateway session's model calls.
//
// A model call is what moves a turn: on a new user prompt the gateway
// classifies it, revokes the previous turn's leases and mints the next, or
// keeps them for a turn that asks for the same authority. The session's token (GATEWAY_MCP_TOKEN, the one /mcp already requires) is the
// right to do that. With GATEWAY_MODEL_AUTH=token a model call without it is
// refused before the inference plane reads it, so a subagent's harness, or any
// other process that reaches the port, cannot start, revoke or re-classify
// this session's turns. Claude Code sends it as ANTHROPIC_AUTH_TOKEN
// (Authorization: Bearer) or ANTHROPIC_API_KEY (x-api-key); the gateway takes
// both headers off before the request goes upstream.
//
// Production requires it, and so does a subagent's session (one presenting a
// delegated lease, AXIS_PARENT_LEASE_ID); elsewhere it is opt-in. A subagent's
// session has a token of its own, never its parent's: spawn_subagent_session.sh
// and delegate mint it. The harness the gateway starts in the session VM gets
// the gateway's own.

import { createHash, timingSafeEqual } from "node:crypto";

const MODES = ["off", "token"];

/** Refused model calls written to the ledger: the first at once, then at most one per interval. */
export const REFUSAL_INTERVAL_MS = 10_000;

/** "token" when this session's model calls need its token, else "off". A
 *  session behind a door always does: any desk user can reach the port, and
 *  only the one who started the session holds its token. */
export function modelAuthMode(env = {}, { production = false } = {}) {
  const set = String(env.GATEWAY_MODEL_AUTH ?? "").trim();
  if (set && !MODES.includes(set)) throw new Error(`GATEWAY_MODEL_AUTH must be off|token, got ${set}`);
  if (production || String(env.AXIS_PARENT_LEASE_ID ?? "").trim() || String(env.GATEWAY_SESSION_DOOR ?? "").trim()) return "token";
  return set || "off";
}

/** Claude Code checks that its endpoint is reachable with a bare HEAD /, sent
 *  without credentials even when it holds a token. The gateway answers it
 *  itself: it reaches no upstream and is not a refusal. */
export function isReachabilityProbe(method, path) {
  return method === "HEAD" && path === "/";
}

/** The credentials a client sent: Authorization: Bearer, then x-api-key. */
export function presentedCredentials(headers = {}) {
  const out = [];
  const bearer = /^Bearer\s+(.+)$/i.exec(String(headers.authorization ?? ""));
  if (bearer && bearer[1].trim()) out.push(bearer[1].trim());
  const key = headers["x-api-key"];
  if (typeof key === "string" && key.trim()) out.push(key.trim());
  return out;
}

function sameSecret(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Whether one of the presented credentials is the session's token. */
export function credentialOk(presented, token) {
  return Boolean(token) && presented.some((p) => sameSecret(p, token));
}

/** Takes the client's credentials off a request before it goes upstream. */
export function stripCredentials(headers) {
  delete headers.authorization;
  delete headers["x-api-key"];
}

/** A fingerprint of a refused credential, never the credential: another
 *  session's token is recognisable by the same digest of it. */
export function credentialDigest(credential) {
  if (!credential) return null;
  return `sha256:${createHash("sha256").update(String(credential)).digest("hex").slice(0, 16)}`;
}

/**
 * Records refused model calls without letting a caller flood the ledger. The
 * first refusal is written at once, then at most one per interval; each row
 * counts the refusals before it that were not written (`suppressed`), so rows
 * plus their `suppressed` add up to every refusal. close() writes the last
 * one still pending.
 */
export function createRefusalLog({ write, intervalMs = REFUSAL_INTERVAL_MS, now = Date.now }) {
  let last = -Infinity;
  let skipped = 0;
  let pending = null;
  return {
    refused(record) {
      const t = now();
      if (t - last < intervalMs) {
        skipped += 1;
        pending = record;
        return;
      }
      last = t;
      write({ ...record, suppressed: skipped });
      skipped = 0;
      pending = null;
    },
    close() {
      if (!pending) return;
      write({ ...pending, suppressed: skipped - 1 });
      skipped = 0;
      pending = null;
    },
  };
}
