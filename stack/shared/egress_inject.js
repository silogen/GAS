// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Gateway egress hop. Derive after the run receipt, inject on the gateway,
// then strip. The token never goes to AXIS env or MCP text.
// Only a parsed `git push [remote] [ref]` is forwarded — never the raw agent
// command. Standing unwrap reads daemon env (GITHUB_PAT / EGRESS_GITHUB_TOKEN),
// not the sandbox.

import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { chmodSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { egressHasAudience } from "./catalog.js";
import { defaultEgressDerivation } from "./egress_mint.js";

const SAFE_REF = /^[A-Za-z0-9._/@:+~-]+$/;
const LOOKS_PUSH = /^\s*git\s+push\b/;

export function looksLikeGitPush(command) {
  return typeof command === "string" && LOOKS_PUSH.test(command);
}

/** Strict parse. Flags, extra words, or unsafe charset → null. */
export function parseGitPush(command) {
  if (typeof command !== "string") return null;
  const m = command.match(/^\s*git\s+push(?:\s+(\S+))?(?:\s+(\S+))?\s*$/);
  if (!m) return null;
  const remote = m[1] || "origin";
  const ref = m[2] || "HEAD";
  if (remote.startsWith("-") || ref.startsWith("-")) return null;
  if (!SAFE_REF.test(remote) || !SAFE_REF.test(ref)) return null;
  return { remote, ref };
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

export function standingUnwrap(audience, env = process.env) {
  if (audience === "github") {
    return String(env.GITHUB_PAT || env.EGRESS_GITHUB_TOKEN || "").trim();
  }
  return "";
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

export function githubPushForward(token, { cwd, remote, ref, execFileImpl = execFile } = {}) {
  const askpass = writeAskpass();
  return new Promise((resolve) => {
    execFileImpl(
      "git",
      ["-c", "credential.helper=", "push", remote, ref],
      {
        cwd: cwd || process.cwd(),
        timeout: 120_000,
        maxBuffer: 16 * 1024 * 1024,
        env: {
          PATH: process.env.PATH,
          GIT_TERMINAL_PROMPT: "0",
          GIT_ASKPASS: askpass,
          EGRESS_ASKPASS_TOKEN: token,
        },
      },
      (err, stdout, stderr) => {
        try {
          unlinkSync(askpass);
        } catch {
          /* already gone */
        }
        resolve({
          code: err && typeof err.code === "number" ? err.code : err ? 1 : 0,
          stdout: stdout || "",
          stderr: stderr || "",
          stdoutRaw: stdout || "",
          stderrRaw: stderr || "",
          timedOut: Boolean(err && err.killed),
          durationMs: 0,
        });
      },
    );
  });
}

/**
 * Mint, hand the token only to `forward`, never return it.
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
