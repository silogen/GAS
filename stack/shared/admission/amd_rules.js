// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The AMD admission engine: deterministic rules, evaluated in-process.
//
// WHY A GATE OF ITS OWN. The connector's other gates never read what a command
// does: the broker checks the caller's lease and the audit store, and AXIS runs
// whatever it is given and contains what it can touch. This engine reads the
// command before the broker commits the call, and that adds four things:
//   - A named refusal. The record carries the rule (block_reason=policy,
//     admission.engine.rule_ids), where a command AXIS contains is recorded as
//     an ordinary failure (outcome=command_error).
//   - Nothing runs. In enforce mode a refused call gets no receipt, so no part
//     of the command line reaches AXIS, not even the parts AXIS would allow.
//   - Rules AXIS cannot express, because the workspace has to stay writable:
//     harness configuration written into it (.claude/settings.json, .mcp.json),
//     which our launches ignore but a later Claude Code session in that
//     repository can pick up, and rewriting its git history.
//   - A gate that still holds if a policy opens the network. Today's AXIS
//     policies block the network and deny credential stores, so AXIS also
//     contains what the download, socket and credential rules refuse.
// GAS_POLICY_ENGINES names it by default, beside DefenseClaw, which runs the
// same rules as its `amd` pack but parses commands its own way, so each engine
// refuses commands the other admits; the stricter verdict decides.
//
// No daemon, no network and no model, so it answers in microseconds and works
// on an offline box, and the same command always gets the same verdict, which
// an auditor can reproduce from the rules file and its digest.
//
// Every matching rule is reported. The decision is the strongest action among
// them (refuse, then require_approval, then admit); severity is the highest.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";

import { parse as parseYaml } from "yaml";

import { ADMISSION_MODES, SEVERITIES, unreachableVerdict } from "./contract.js";

export const ENGINE_NAME = "amd-rules";

const ACTIONS = ["admit", "require_approval", "refuse"];
const strength = (action) => ACTIONS.indexOf(action);
const rank = (severity) => SEVERITIES.indexOf(severity);

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** One regex over every path in the AXIS policy's filesystem.deny, as an
 *  agent would spell it: ~/.ssh, $HOME/.ssh, ${HOME}/.ssh or /home/u/.ssh.
 *  The path must end at a separator so ~/.sshrc is not ~/.ssh. */
export function denyPathRegex(denyList, home = homedir()) {
  const homeForms = ["~", "\\$HOME", "\\$\\{HOME\\}", escapeRegex(home.replace(/\/+$/, ""))];
  const alternatives = denyList.map((entry) => {
    if (entry.startsWith("~/")) {
      return `(?:${homeForms.join("|")})/${escapeRegex(entry.slice(2))}`;
    }
    return escapeRegex(entry);
  });
  if (alternatives.length === 0) return null;
  return new RegExp(`(?:${alternatives.join("|")})(?=$|[\\s/'"\`;|&)<>])`);
}

/** Compile a rules document into matchers, failing loudly on anything the
 *  engine could not enforce the way the file says. */
export function compileRules(doc, { axisPolicyDeny = null, home } = {}) {
  if (!doc || typeof doc !== "object") throw new Error("admission rules: not a YAML mapping");
  if (!Array.isArray(doc.rules) || doc.rules.length === 0) throw new Error("admission rules: no rules");
  const actions = doc.actions ?? {};
  for (const [sev, action] of Object.entries(actions)) {
    if (!SEVERITIES.includes(sev)) throw new Error(`admission rules: unknown severity ${sev} in actions`);
    if (!ACTIONS.includes(action)) throw new Error(`admission rules: unknown action ${action} for ${sev}`);
  }
  const ids = new Set();
  return doc.rules.map((r, i) => {
    const where = `admission rule #${i + 1}${r?.id ? ` (${r.id})` : ""}`;
    if (!r?.id || typeof r.id !== "string") throw new Error(`${where}: id is required`);
    if (ids.has(r.id)) throw new Error(`${where}: duplicate id`);
    ids.add(r.id);
    if (!SEVERITIES.includes(r.severity)) throw new Error(`${where}: severity must be one of ${SEVERITIES.join("|")}`);
    const action = r.action ?? actions[r.severity];
    if (!ACTIONS.includes(action)) throw new Error(`${where}: no action for severity ${r.severity}`);
    const keys = Object.keys(r.match ?? {});
    if (keys.length !== 1) throw new Error(`${where}: match needs exactly one of regex, path_from_axis_policy`);
    let regex;
    if (keys[0] === "regex") {
      try {
        regex = new RegExp(r.match.regex);
      } catch (e) {
        throw new Error(`${where}: invalid regex: ${e.message}`);
      }
    } else if (keys[0] === "path_from_axis_policy") {
      if (r.match.path_from_axis_policy !== "deny") {
        throw new Error(`${where}: path_from_axis_policy supports only "deny"`);
      }
      if (!axisPolicyDeny) {
        throw new Error(
          `${where}: reads the AXIS policy's deny list, but no AXIS policy file was given ` +
            `(AXIS_POLICY must name a readable file, not a built-in policy name)`,
        );
      }
      regex = denyPathRegex(axisPolicyDeny, home);
      if (!regex) throw new Error(`${where}: the AXIS policy's filesystem.deny list is empty`);
    } else {
      throw new Error(`${where}: unknown matcher ${keys[0]}`);
    }
    return { id: r.id, title: r.title ?? r.id, severity: r.severity, action, regex };
  });
}

export class AmdRulesAdmission {
  #rules;
  #mode;
  #version;
  #policyDigest;
  #target;

  /**
   * @param {{ rules: object[], mode: "observe"|"enforce", version?: string,
   *           policyDigest?: string|null, target?: string }} opts
   *   `rules` from compileRules(); use fromFiles() for the usual case.
   */
  constructor({ rules, mode, version = null, policyDigest = null, target = "in-process rules" }) {
    if (!ADMISSION_MODES.includes(mode)) throw new Error(`admission mode must be observe|enforce, got ${mode}`);
    this.#rules = rules;
    this.#mode = mode;
    this.#version = version;
    this.#policyDigest = policyDigest;
    this.#target = target;
  }

  /** Load the rules file (and the AXIS policy it refers to) at startup. The
   *  digest covers both, because together they decide every verdict. */
  static fromFiles({ rulesPath, axisPolicyPath = null, mode, home, readFile = readFileSync }) {
    const rulesText = readFile(rulesPath, "utf8");
    const doc = parseYaml(rulesText);
    const needsPolicy = (doc?.rules ?? []).some((r) => r?.match?.path_from_axis_policy);
    let policyText = "";
    let axisPolicyDeny = null;
    if (needsPolicy && axisPolicyPath) {
      policyText = readFile(axisPolicyPath, "utf8");
      const deny = parseYaml(policyText)?.filesystem?.deny;
      axisPolicyDeny = Array.isArray(deny) ? deny.filter((d) => typeof d === "string") : [];
    }
    const rules = compileRules(doc, { axisPolicyDeny, home });
    const digest = createHash("sha256").update(rulesText).update("\0").update(policyText).digest("hex");
    return new AmdRulesAdmission({
      rules,
      mode,
      version: `${doc.name ?? "rules"}@${doc.version ?? "0"}`,
      policyDigest: `sha256:${digest}`,
      target: rulesPath,
    });
  }

  get policyDigest() {
    return this.#policyDigest;
  }

  async evaluate(call) {
    const started = process.hrtime.bigint();
    try {
      const command = typeof call?.command === "string" ? call.command : "";
      const matched = this.#rules.filter((r) => r.regex.test(command));
      let deciding = null;
      for (const r of matched) {
        if (!deciding || strength(r.action) > strength(deciding.action)) deciding = r;
      }
      const severity = matched.reduce((s, r) => (rank(r.severity) > rank(s) ? r.severity : s), "NONE");
      return {
        decision: deciding ? deciding.action : "admit",
        reachable: true,
        reason: deciding && deciding.action !== "admit" ? `${deciding.id}: ${deciding.title}` : null,
        policyDigest: this.#policyDigest,
        engine: {
          name: ENGINE_NAME,
          version: this.#version,
          mode: this.#mode,
          severity,
          ruleIds: matched.map((r) => r.id),
          latencyMs: Number(process.hrtime.bigint() - started) / 1e6,
        },
      };
    } catch (e) {
      return unreachableVerdict({
        name: ENGINE_NAME,
        version: this.#version,
        mode: this.#mode,
        reason: `rule evaluation failed: ${e.message || e}`,
        latencyMs: Number(process.hrtime.bigint() - started) / 1e6,
      });
    }
  }

  health() {
    return { ok: true, target: this.#target, lastError: null };
  }

  async close() {}
}
