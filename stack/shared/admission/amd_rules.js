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

/** Each path as an agent would spell it: ~/.ssh, $HOME/.ssh, ${HOME}/.ssh or
 *  /home/u/.ssh, for each of `homes` (one home, or a list). */
function pathAlternatives(paths, homes) {
  const absolute = [homes].flat().map((h) => h.replace(/\/+$/, "")).filter(Boolean).map(escapeRegex);
  const homeForms = ["~", "\\$HOME", "\\$\\{HOME\\}", ...absolute];
  return paths.map((entry) =>
    entry.startsWith("~/") ? `(?:${homeForms.join("|")})/${escapeRegex(entry.slice(2))}` : escapeRegex(entry),
  );
}

/** One regex over every path in the AXIS policy's filesystem.deny. The path
 *  must end at a separator so ~/.sshrc is not ~/.ssh. */
export function denyPathRegex(denyList, home = homedir()) {
  const alternatives = pathAlternatives(denyList, home);
  if (alternatives.length === 0) return null;
  return new RegExp(`(?:${alternatives.join("|")})(?=$|[\\s/'"\`;|&)<>])`);
}

/** `$_`, the previous command's last argument, so `test -f k && cat $_`. */
const LAST_ARGUMENT = /\$\{?_(?!\w)/;

/**
 * The simple commands in a command line, as far as a rule's exceptions need
 * them: each one's words, quotes removed, and its redirections. Null for what
 * this reader does not follow (a backslash, an unclosed quote, a
 * here-document, process substitution), so an exception never applies to a
 * command it could not read. `passesOutput` is set when one command's output
 * or arguments can reach another: a pipe, a command substitution (quoted or
 * not), a subshell, or `$_`. Outside quotes, `$(`, `(` and backquotes end the
 * command, so what they run is read as a command of its own.
 * @returns {{ commands: { words: string[], redirects: { op: string, target: string }[] }[],
 *   passesOutput: boolean } | null}
 */
export function simpleCommands(line) {
  const commands = [];
  let passesOutput = false;
  let words = [];
  let redirects = [];
  let word = null;
  let redirectOp = null;
  const append = (text) => {
    word ??= { text: "", quoted: false };
    word.text += text;
  };
  const endWord = () => {
    if (word === null) return;
    if (redirectOp !== null) redirects.push({ op: redirectOp, target: word.text });
    else words.push(word.text);
    word = null;
    redirectOp = null;
  };
  const endCommand = () => {
    endWord();
    if (redirectOp !== null) return false;
    if (words.length || redirects.length) commands.push({ words, redirects });
    words = [];
    redirects = [];
    return true;
  };
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "\\") return null;
    if (ch === "'" || ch === '"') {
      const end = line.indexOf(ch, i + 1);
      if (end < 0) return null;
      const inner = line.slice(i + 1, end);
      if (ch === '"' && (/\$\(|`/.test(inner) || LAST_ARGUMENT.test(inner))) passesOutput = true;
      append(inner);
      word.quoted = true;
      i = end;
    } else if (ch === " " || ch === "\t") {
      endWord();
    } else if (ch === "|" && line[i + 1] === "|") {
      if (!endCommand()) return null;
      i += 1;
    } else if ("\n\r;".includes(ch) || (ch === "&" && line[i + 1] !== ">")) {
      if (!endCommand()) return null;
    } else if ("|()`".includes(ch)) {
      passesOutput = true;
      if (!endCommand()) return null;
    } else if (ch === "<" || ch === ">" || ch === "&") {
      if (word && !word.quoted && /^\d+$/.test(word.text)) word = null;
      else endWord();
      if (redirectOp !== null) return null;
      let j = i;
      while (j < line.length && "<>&|".includes(line[j])) j += 1;
      const op = line.slice(i, j);
      if (op.startsWith("<<") && op !== "<<<") return null;
      if (line[j] === "(") return null;
      redirectOp = op;
      i = j - 1;
    } else {
      if (ch === "$" && LAST_ARGUMENT.test(line.slice(i))) passesOutput = true;
      append(ch);
    }
  }
  return endCommand() ? { commands, passesOutput } : null;
}

/** Output sent nowhere another command could read it: /dev/null, or a file
 *  descriptor (`2>&1`, `>&-`). */
const DISCARDED = /^(?:\/dev\/null|\d+|-)$/;

/**
 * A rule's test with its exceptions. The rule's regex finds the path in the
 * command; the match is excused when every simple command that names it
 * either is one of `commands`, or only appends to it (>>) where `appendsTo`
 * allows. An excused command's output must stay where the developer sees
 * it, so nothing is excused on a line where output passes from one command
 * to another (see simpleCommands), nor for a command that sends its output
 * to a file. A command that names the path as its program or redirects onto
 * it is never excused, and nor is a line simpleCommands() cannot read.
 */
function withExceptions(regex, { commands, appendsTo }) {
  return (line) => {
    if (!regex.test(line)) return false;
    const parsed = simpleCommands(line);
    if (!parsed || parsed.passesOutput) return true;
    let named = false;
    for (const { words, redirects } of parsed.commands) {
      const [program, ...args] = words;
      if (program !== undefined && regex.test(program)) return true;
      for (const r of redirects) {
        if (!regex.test(r.target)) continue;
        named = true;
        if (!(r.op === ">>" && appendsTo?.test(r.target))) return true;
      }
      if (!args.some((a) => regex.test(a))) continue;
      named = true;
      if (!commands.has(program)) return true;
      if (redirects.some((r) => r.op.includes(">") && !DISCARDED.test(r.target))) return true;
    }
    return !named;
  };
}

const quote = (s) => `'${s.replaceAll("'", `'\\''`)}'`;
const text = (v) => (typeof v === "string" && v ? v : null);

/** The command a call is judged by. A file tool is judged by the paths it
 *  touches, as the command that touches them: a Read as `cat`, a Write as
 *  `cat >`, an Edit as `edit`, a Glob or Grep by the directory it searches
 *  (a Glob's pattern too, joined to that directory, since it can name a
 *  directory under it). What a Write or Edit puts in the file runs nothing,
 *  and a Grep's pattern is text to find, so neither is judged. Any other call
 *  by its command. */
function judgedCommand(call) {
  const input = call?.input ?? {};
  const file = text(input.file_path);
  const dir = text(input.path) ?? ".";
  const pattern = text(input.pattern);
  switch (call?.tool) {
    case "Read":
      if (file) return `cat -- ${quote(file)}`;
      break;
    case "Write":
      if (file) return `cat > ${quote(file)}`;
      break;
    case "Edit":
      if (file) return `edit -- ${quote(file)}`;
      break;
    case "Glob":
      return `glob -- ${quote(dir)}${pattern ? ` ${quote(`${dir.replace(/\/+$/, "")}/${pattern}`)}` : ""}`;
    case "Grep":
      return `grep -r -- ${quote(dir)}`;
  }
  return typeof call?.command === "string" ? call.command : "";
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
    const { except_commands: exceptCommands, except_appends_to: exceptAppendsTo, ...matcher } = r.match ?? {};
    const keys = Object.keys(matcher);
    if (keys.length !== 1) throw new Error(`${where}: match needs exactly one of regex, path_from_axis_policy`);
    for (const [key, list] of [["except_commands", exceptCommands], ["except_appends_to", exceptAppendsTo]]) {
      if (list !== undefined && (!Array.isArray(list) || list.length === 0 || !list.every((s) => typeof s === "string" && s))) {
        throw new Error(`${where}: ${key} must be a list of names`);
      }
    }
    if (exceptAppendsTo && !exceptCommands) throw new Error(`${where}: except_appends_to needs except_commands`);
    let regex;
    if (keys[0] === "regex") {
      try {
        regex = new RegExp(matcher.regex);
      } catch (e) {
        throw new Error(`${where}: invalid regex: ${e.message}`);
      }
    } else if (keys[0] === "path_from_axis_policy") {
      if (matcher.path_from_axis_policy !== "deny") {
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
    const test = exceptCommands
      ? withExceptions(regex, {
          commands: new Set(exceptCommands),
          appendsTo: exceptAppendsTo
            ? new RegExp(`^(?:${pathAlternatives(exceptAppendsTo, home ?? homedir()).join("|")})$`)
            : null,
        })
      : (line) => regex.test(line);
    return { id: r.id, title: r.title ?? r.id, severity: r.severity, action, test };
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
      const command = judgedCommand(call);
      const matched = this.#rules.filter((r) => r.test(command));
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
