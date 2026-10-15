// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Gateway egress hop. Derive after the run receipt, inject on the gateway,
// then strip. The token never goes to AXIS env or MCP text.
// Only a parsed `git push [remote] [ref]` is forwarded — never the raw agent
// command. Standing unwrap does not read GITHUB_PAT or an installation token;
// the secret is not in the gateway process. apply issues a synthetic ticket
// from the credential proxy and githubPushForward hands that ticket to git.
// Host inject is an interim bridge (Halo has no AXIS proxy / CAP_NET_ADMIN).
// The grant names a dest and handle, never the secret. Q3: same-identity
// extra process is not isolation; deskside target is helper + microVM.

import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { chmodSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { egressHasAudience } from "./catalog.js";
import { credentialTicketSock, revokeTicketHttp } from "./credential_proxy.js";
import { defaultEgressDerivation } from "./egress_mint.js";

const SAFE_REF = /^[A-Za-z0-9._/@:+~-]+$/;
const SAFE_SHA = /^[0-9a-f]{40,64}$/;
const LOOKS_PUSH = /^\s*git\s+push\b/;

export function looksLikeGitPush(command) {
  return typeof command === "string" && LOOKS_PUSH.test(command);
}

/** Strict parse. Flags, extra words, or unsafe charset → null.
 *  remote/ref here are only compared to a PublishGrant; they are not the dest. */
export function parseGitPush(command) {
  if (typeof command !== "string") return null;
  const m = command.match(/^\s*git\s+push(?:\s+(\S+))?(?:\s+(\S+))?\s*$/);
  if (!m) return null;
  const argvRemote = Boolean(m[1]);
  const argvRef = Boolean(m[2]);
  const remote = m[1] || "";
  const ref = m[2] || "";
  if (remote.startsWith("-") || ref.startsWith("-")) return null;
  if (remote && !SAFE_REF.test(remote)) return null;
  if (ref && !SAFE_REF.test(ref)) return null;
  return { remote, ref, argvRemote, argvRef };
}

export function classifyEgressAudience(command, egress) {
  if (!parseGitPush(command)) return null;
  if (egressHasAudience(egress, "github")) return "github";
  return null;
}

/** After admit: refuse, inject on the gateway, or send the command to AXIS. */
export function decideEgressHop(command, egress) {
  if (looksLikeGitPush(command) && !parseGitPush(command)) {
    return { action: "refuse", reason: "parse", audience: null, parsed: null };
  }
  const parsed = parseGitPush(command);
  const audience = classifyEgressAudience(command, egress);
  if (looksLikeGitPush(command) && !audience) {
    return { action: "refuse", reason: "no_audience", audience: null, parsed };
  }
  if (audience) {
    return { action: "inject", reason: null, audience, parsed };
  }
  return { action: "axis", reason: null, audience: null, parsed: null };
}

/** PAT has left the gateway process. Remaining env values are not used. */
export function standingUnwrap(_audience, _env = process.env) {
  return "";
}

function gitProxyArgs(proxyUrl) {
  const url = String(proxyUrl || "").trim().replace(/\/$/, "");
  if (!url) return [];
  // insteadOf rewrites https://<host>/ to the proxy /tls/<host>/ path.
  // Empty http(s).proxy clears a user/env proxy so git does not send
  // absolute-form URLs through this process (double-pass 401). SSH remotes
  // are not https:// and are not rewritten.
  return [
    "-c",
    "http.proxy=",
    "-c",
    "https.proxy=",
    "-c",
    `url.${url}/tls/.insteadOf=https://`,
  ];
}

function cleanupTicket(ticket, { revokeTicket, ticketSock } = {}) {
  if (!String(ticket || "").startsWith("tkt_")) return Promise.resolve();
  if (typeof revokeTicket === "function") return Promise.resolve(revokeTicket(ticket));
  const sock = String(ticketSock || credentialTicketSock() || "").trim();
  if (!sock) return Promise.resolve();
  return revokeTicketHttp(sock, ticket);
}

function afterGit(ticket, opts, result) {
  return cleanupTicket(ticket, opts).then(
    () => result,
    () => result,
  );
}

function writeAskpass() {
  const path = join(tmpdir(), `gas-askpass-${randomUUID()}`);
  writeFileSync(path, "#!/bin/sh\nprintf '%s' \"$EGRESS_ASKPASS_TOKEN\"\n", { mode: 0o700 });
  try {
    chmodSync(path, 0o700);
  } catch {
    /* Windows */
  }
  return path;
}

function qualifyHeadsRef(ref) {
  const r = String(ref || "");
  if (r.startsWith("refs/")) return r;
  return `refs/heads/${r}`;
}

function gitCredentialEnv(token, askpass) {
  return {
    PATH: process.env.PATH,
    GIT_TERMINAL_PROMPT: "0",
    GIT_ASKPASS: askpass,
    EGRESS_ASKPASS_TOKEN: token || "",
  };
}

const MISSING_DEST_REF =
  /couldn't find remote ref|unadvertised object|no such ref/i;

/** Fetch exit: missing dest ref is empty dest; anything else is fail-closed. */
export function interpretDestFetch({ code, stderr, stdout } = {}) {
  const text = `${stderr || ""}\n${stdout || ""}`;
  if (code === 0) return { ok: true, missing: false };
  if (MISSING_DEST_REF.test(text)) return { ok: true, missing: true };
  return { ok: false, missing: false };
}

const DEFAULT_DEST_TIP = "refs/gas-dest/tip";

const STALE_INFO = /\[rejected\] \(stale info\)/i;

function porcelainLineForRef(text, ref) {
  const dst = qualifyHeadsRef(ref);
  for (const line of String(text || "").split(/\r?\n/)) {
    const m = /^( |[*+=!-])\t([^\t]+)\t(.*)$/.exec(line);
    if (!m) continue;
    const spec = m[2];
    const colon = spec.lastIndexOf(":");
    const to = colon === -1 ? spec : spec.slice(colon + 1);
    if (to === dst || to === String(ref || "")) {
      return { flag: m[1], summary: m[3] || "" };
    }
  }
  return null;
}

/** Porcelain push: exit 0 is applied. `!` + `[rejected] (stale info)` is dest
 *  CAS. Any other `!` on our dest ref is remote reject (hook/policy). Other
 *  failures are network/auth (slot stays live). */
export function interpretPushPorcelain({ code, stdout, stderr } = {}, ref) {
  const exit = code ?? 1;
  const hit = porcelainLineForRef(`${stdout || ""}\n${stderr || ""}`, ref);
  const summary = hit?.summary || null;
  if (exit === 0) return { ok: true, stale: false, rejected: false, summary };
  if (hit?.flag === "!") {
    if (STALE_INFO.test(hit.summary)) {
      return { ok: false, stale: true, rejected: false, summary };
    }
    return { ok: false, stale: false, rejected: true, summary };
  }
  return { ok: false, stale: false, rejected: false, summary: null };
}

/**
 * Fetch only the grant dest ref into `tipRef` (default `refs/gas-dest/tip`).
 * `remote` is the grant URL. The `+` updates that local pointer; it is not a force-push of dest.
 */
export function githubFetchRef(
  ticket,
  {
    cwd,
    remote,
    ref,
    tipRef = DEFAULT_DEST_TIP,
    proxyUrl,
    ticketSock,
    revokeTicket,
    execFileImpl = execFile,
  } = {},
) {
  const opts = { ticketSock, revokeTicket };
  const dst = qualifyHeadsRef(ref);
  const tip = String(tipRef || DEFAULT_DEST_TIP);
  if (!remote || !SAFE_REF.test(String(remote)) || String(remote).startsWith("-")) {
    return afterGit(ticket, opts, {
      code: 1,
      stdout: "",
      stderr: "publish grant dest missing",
      stdoutRaw: "",
      stderrRaw: "publish grant dest missing",
    });
  }
  if (
    !SAFE_REF.test(dst) ||
    dst.startsWith("-") ||
    !SAFE_REF.test(tip) ||
    tip.startsWith("-") ||
    !String(ticket || "").startsWith("tkt_")
  ) {
    return afterGit(ticket, opts, {
      code: 1,
      stdout: "",
      stderr: "publish grant dest missing",
      stdoutRaw: "",
      stderrRaw: "publish grant dest missing",
    });
  }
  const spec = `+${dst}:${tip}`;
  const askpass = writeAskpass();
  return new Promise((resolve) => {
    execFileImpl(
      "git",
      ["-c", "credential.helper=", ...gitProxyArgs(proxyUrl), "fetch", "--no-tags", remote, spec],
      {
        cwd: cwd || process.cwd(),
        timeout: 120_000,
        maxBuffer: 16 * 1024 * 1024,
        env: gitCredentialEnv(ticket, askpass),
      },
      (err, stdout, stderr) => {
        try {
          unlinkSync(askpass);
        } catch {
          /* already gone */
        }
        afterGit(ticket, opts, {
          code: err && typeof err.code === "number" ? err.code : err ? 1 : 0,
          stdout: stdout || "",
          stderr: stderr || "",
          stdoutRaw: stdout || "",
          stderrRaw: stderr || "",
        }).then(resolve);
      },
    );
  });
}

export function githubPushForward(
  ticket,
  {
    cwd,
    remote,
    ref,
    sha,
    expected_old,
    proxyUrl,
    ticketSock,
    revokeTicket,
    execFileImpl = execFile,
  } = {},
) {
  const opts = { ticketSock, revokeTicket };
  const dst = qualifyHeadsRef(ref);
  const expect = String(expected_old || "");
  // Explicit --force-with-lease=<ref>:<expect> only. Never the bare form: a
  // main-only clone has no tracking ref, so bare lease compares nothing and
  // is disarmed. Empty dest stores zeros on the grant (wire old-id); porcelain
  // empty expect after the colon is the documented "ref must not exist" CAS.
  const leaseExpect = /^0+$/.test(expect) ? "" : expect;
  if (
    !remote ||
    !SAFE_REF.test(dst) ||
    dst.startsWith("-") ||
    !SAFE_SHA.test(String(sha || "")) ||
    !SAFE_SHA.test(expect) ||
    !String(ticket || "").startsWith("tkt_")
  ) {
    return afterGit(ticket, opts, {
      code: 1,
      stdout: "",
      stderr: "publish grant dest, sha, expected_old, or ticket missing",
      stdoutRaw: "",
      stderrRaw: "publish grant dest, sha, expected_old, or ticket missing",
      timedOut: false,
      durationMs: 0,
    });
  }
  const askpass = writeAskpass();
  return new Promise((resolve) => {
    execFileImpl(
      "git",
      [
        "-c",
        "credential.helper=",
        ...gitProxyArgs(proxyUrl),
        "push",
        "--porcelain",
        `--force-with-lease=${dst}:${leaseExpect}`,
        remote,
        `${sha}:${dst}`,
      ],
      {
        cwd: cwd || process.cwd(),
        timeout: 120_000,
        maxBuffer: 16 * 1024 * 1024,
        env: gitCredentialEnv(ticket, askpass),
      },
      (err, stdout, stderr) => {
        try {
          unlinkSync(askpass);
        } catch {
          /* already gone */
        }
        afterGit(ticket, opts, {
          code: err && typeof err.code === "number" ? err.code : err ? 1 : 0,
          stdout: stdout || "",
          stderr: stderr || "",
          stdoutRaw: stdout || "",
          stderrRaw: stderr || "",
          timedOut: Boolean(err && err.killed),
          durationMs: 0,
        }).then(resolve);
      },
    );
  });
}

/**
 * Mint a synthetic ticket, hand it only to `forward`, never return the standing secret.
 * @returns {{ ok: boolean, reason: string|null, result: object|null, cred_ref: string|null }}
 */
export async function injectEgress({
  lease,
  audience,
  request_id,
  approvalSatisfied = true,
  unwrap,
  forward,
  derivation = defaultEgressDerivation,
}) {
  const minted = derivation.derive({
    lease,
    audience,
    request_id,
    approvalSatisfied,
    unwrap,
  });
  if (!minted.ok) {
    return { ok: false, reason: minted.reason, result: null, cred_ref: null };
  }
  try {
    const result = await forward(minted.token);
    return { ok: true, reason: null, result, cred_ref: minted.cred_ref };
  } catch (err) {
    return {
      ok: false,
      reason: err?.message || "forward_failed",
      result: null,
      cred_ref: minted.cred_ref,
    };
  }
}
