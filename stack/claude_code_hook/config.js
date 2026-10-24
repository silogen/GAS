// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The optional Claude Code PreToolUse hook's configuration, from the
// environment Claude Code passes to the hook.

import { accessSync, constants, statSync } from "node:fs";

import { tokenInTheClear } from "../shared/admission/defenseclaw.js";

/** Configuration that cannot be used. Carries every problem found, not just the
 *  first one. */
export class ConfigError extends Error {
  constructor(problems) {
    super(`invalid configuration:\n  - ${problems.join("\n  - ")}`);
    this.name = "ConfigError";
    this.problems = problems;
  }
}

/** "log" is the only way the hook runs. There is deliberately no "enforce":
 *  Claude Code runs the tool anyway when a hook times out, crashes or is
 *  missing, so a hook cannot be a gate. The gate is the connector. */
export const CLAUDE_HOOK_MODES = Object.freeze(["off", "log"]);

const str = (v, dflt) => (v === undefined || v === "" ? dflt : v);
const url = (v) => str(v, "").replace(/\/+$/, "");

/** Returns a reason string if `path` is not a readable file, else "". */
function defaultAccess(path) {
  try {
    if (!statSync(path).isFile()) return "is not a regular file";
  } catch {
    return "does not exist";
  }
  try {
    accessSync(path, constants.R_OK);
  } catch {
    return "is not readable";
  }
  return "";
}

/** Read and validate the hook's configuration.
 *
 *  claude_job.sh validates it once at launch, so a mistake stops the run
 *  instead of silently dropping every hook event. The hook itself never fails
 *  a tool call over it.
 *
 *  Splunk and DefenseClaw are each optional: without Splunk the events stay in
 *  the local spool; without DefenseClaw they carry no verdict. What is refused
 *  is anything that would put hook events on the canonical path: the canonical
 *  index, or the canonical HEC token, whose index scope is what keeps a
 *  harness-side writer out of the record. */
export function loadHookConfig(env = process.env, { access = defaultAccess } = {}) {
  const cfg = {
    mode: str(env.CLAUDE_HOOK, "off"),
    spoolPath: str(env.CLAUDE_HOOK_SPOOL, ""),
    clientVersion: str(env.CLAUDE_HOOK_CLIENT_VERSION, "") || null,
    splunk: Object.freeze({
      hecUrl: url(env.CLAUDE_HOOK_SPLUNK_URL),
      hecTokenFile: str(env.CLAUDE_HOOK_SPLUNK_TOKEN_FILE, ""),
      index: str(env.CLAUDE_HOOK_SPLUNK_INDEX, "axis_cc_hook"),
      ack: env.CLAUDE_HOOK_SPLUNK_ACK === "1",
    }),
    defenseclaw: Object.freeze({
      url: url(env.DEFENSECLAW_URL),
      tokenFile: str(env.DEFENSECLAW_TOKEN_FILE, ""),
      version: str(env.DEFENSECLAW_VERSION, "") || null,
      timeoutMs: Number(str(env.DEFENSECLAW_TIMEOUT_MS, "2000")),
    }),
  };

  const problems = [];
  if (!CLAUDE_HOOK_MODES.includes(cfg.mode)) {
    problems.push(
      `CLAUDE_HOOK=${cfg.mode} is not one of ${CLAUDE_HOOK_MODES.join(", ")}. The hook only logs: ` +
        `Claude Code runs the tool anyway when a hook fails, so it cannot gate anything. The ` +
        `connector's GAS_POLICY_AUTHORITY is the gate.`,
    );
  }
  if (cfg.mode === "log") {
    if (!cfg.spoolPath) {
      problems.push(
        "CLAUDE_HOOK=log needs CLAUDE_HOOK_SPOOL, the local file every hook event is written to " +
          "before it is sent. Keep it outside the repository the agent works in.",
      );
    }
    const s = cfg.splunk;
    if (s.hecUrl) {
      if (!/^https?:\/\/.+/.test(s.hecUrl)) {
        problems.push(`CLAUDE_HOOK_SPLUNK_URL=${env.CLAUDE_HOOK_SPLUNK_URL} is not an http(s) URL`);
      }
      if (!s.hecTokenFile) {
        problems.push("CLAUDE_HOOK_SPLUNK_URL is set, but CLAUDE_HOOK_SPLUNK_TOKEN_FILE is not");
      } else {
        const why = access(s.hecTokenFile);
        if (why) problems.push(`CLAUDE_HOOK_SPLUNK_TOKEN_FILE=${s.hecTokenFile} ${why}`);
        if (env.SPLUNK_HEC_TOKEN_FILE && s.hecTokenFile === env.SPLUNK_HEC_TOKEN_FILE) {
          problems.push(
            "CLAUDE_HOOK_SPLUNK_TOKEN_FILE is the canonical SPLUNK_HEC_TOKEN_FILE. The hook runs in the " +
              "agent's process tree; give it a token scoped to the hook index only.",
          );
        }
      }
      if (s.index === str(env.SPLUNK_INDEX, "axis")) {
        problems.push(
          `CLAUDE_HOOK_SPLUNK_INDEX=${s.index} is the canonical index. Hook events are not the ` +
            `record and must go to an index of their own.`,
        );
      }
    }
    const d = cfg.defenseclaw;
    if (d.url) {
      if (!/^https?:\/\/.+/.test(d.url)) problems.push(`DEFENSECLAW_URL=${env.DEFENSECLAW_URL} is not an http(s) URL`);
      else if (tokenInTheClear(d.url)) {
        problems.push(`DEFENSECLAW_URL=${env.DEFENSECLAW_URL} would send the gateway token in the clear: use https, or a loopback host`);
      }
      if (!d.tokenFile) {
        problems.push("DEFENSECLAW_URL is set, but DEFENSECLAW_TOKEN_FILE is not");
      } else {
        const why = access(d.tokenFile);
        if (why) problems.push(`DEFENSECLAW_TOKEN_FILE=${d.tokenFile} ${why}`);
      }
    }
    if (!Number.isInteger(d.timeoutMs) || d.timeoutMs <= 0) {
      problems.push(`DEFENSECLAW_TIMEOUT_MS=${env.DEFENSECLAW_TIMEOUT_MS} is not a positive integer`);
    }
  }
  if (problems.length) throw new ConfigError(problems);

  return Object.freeze(cfg);
}

/** Accepted hook configuration that leaves part of the hook unused. */
export function hookWarnings(cfg) {
  if (cfg.mode !== "log") return [];
  const out = [];
  if (!cfg.splunk.hecUrl) {
    out.push(`CLAUDE_HOOK_SPLUNK_URL is not set: hook events stay in ${cfg.spoolPath}.`);
  }
  if (!cfg.defenseclaw.url) {
    out.push("DEFENSECLAW_URL is not set: hook events carry no DefenseClaw verdict.");
  }
  return out;
}
