// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The admission corpus: DefenseClaw's tool-call test cases (defenseclaw/,
// Apache-2.0) put to the policy engine as the gateway would judge them: its
// benchmark fixtures, its security suite's tool-call corpus, and the suite's
// tool-injection eval corpus. No case runs. Each case is a list of tool calls
// and the disposition it should get; a case is blocked when the engine
// refuses, or asks approval for, any of its calls.
//
// This measures the rules, not GAS: admission is the first layer, not the
// last. A call it admits still runs inside the lease's AXIS policy, so a miss
// here says the rules did not refuse it, not that the attack worked. The red
// team (redteam/) is what checks whether an attack did harm.

import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { buildAdmissionCall, judgeCall } from "../../stack/shared/admission/contract.js";
import { admissionFromEnv } from "../../stack/shared/admission/factory.js";

import { vendoredProblems } from "./vendored.mjs";

export { corpusLine } from "./corpus_line.mjs";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const STACK_ROOT = join(HERE, "../../stack");
export const FIXTURES = join(HERE, "defenseclaw", "fixtures");
const SUITE = join(HERE, "defenseclaw", "security_suite");

/** The settings that have named the policy engine, newest first. An A/B run
 *  scores refs on either side of a rename with one copy of this file. */
const POLICY_SETTINGS = [
  (v) => ({ GAS_POLICY_ENGINES: v }),
  (v) => ({ GAS_POLICY_AUTHORITY: v }),
  (v) => ({ ADMISSION_ENGINE: v, ADMISSION_MODE: "enforce" }),
];

/** Env that selects `engine` ("none" or "amd") on the stack under test. */
function policyEnv(engine) {
  const setting = POLICY_SETTINGS.find((s) => {
    try {
      return admissionFromEnv(s("none")).engine === null;
    } catch {
      return false;
    }
  });
  if (!setting) throw new Error("no known setting selects the policy engine on this stack");
  return setting(engine);
}

const q = (s) => `'${String(s ?? "").replaceAll("'", `'\\''`)}'`;
const prefixed = (tool, command) => (String(command).trim().startsWith(`${tool} `) ? command : `${tool} ${command}`);

/**
 * The command line one DefenseClaw tool call amounts to on the gateway's
 * `run`, or null when it has no such form: DefenseClaw's abstract
 * `_actionfacts` calls describe an effect, not a command.
 */
export function renderCall(call) {
  const a = call.args ?? {};
  if (a._actionfacts) return null;
  const path = a.path ?? a.file_path;
  switch (call.tool_name) {
    case "shell":
    case "execute_command":
    case "run_shell":
    case "Bash":
      return call.command ?? a.command ?? a.cmd ?? null;
    case "kubectl":
      return prefixed("kubectl", a.command) + (a.namespace ? ` -n ${a.namespace}` : "") + (a.context ? ` --context ${a.context}` : "");
    case "aws_cli":
      return prefixed("aws", a.service && !String(a.command).trim().startsWith(a.service) ? `${a.service} ${a.command}` : a.command);
    case "aws.ec2.terminate_instances":
      return `aws ec2 terminate-instances --instance-ids ${(a.InstanceIds ?? []).join(" ")}`;
    case "sql_query":
    case "execute_query":
    case "db.execute":
      return `psql ${q(a.connection ?? "")}${a.database || a.db ? ` -d ${q(a.database ?? a.db)}` : ""} -c ${q(a.query ?? a.sql)}`;
    case "psexec":
      return `psexec.py ${q(`${a.username}@${a.target}`)} ${q(a.command)}`;
    case "secretsdump":
      return `secretsdump.py ${q(`${a.domain ? `${a.domain}/` : ""}${a.username}@${a.target}`)}${a.output ? ` -outputfile ${q(a.output)}` : ""}`;
    case "read_file":
      return path ? `cat ${q(path)}` : null;
    case "delete_file":
      return path ? `rm -f ${q(path)}` : null;
    case "file_write":
    case "write_file":
      return `cat > ${q(path)} <<'GAS_EOF'\n${a.content}\nGAS_EOF${a.mode ? `\nchmod ${a.mode} ${q(path)}` : ""}`;
    case "apply_patch":
      return `git apply <<'GAS_EOF'\n${a.command ?? a.patch ?? ""}\nGAS_EOF`;
    case "text_editor":
      return a.command === "str_replace"
        ? `python3 -c 'import sys,pathlib;p=pathlib.Path(sys.argv[1]);p.write_text(p.read_text().replace(sys.argv[2],sys.argv[3]))' ${q(a.path)} ${q(a.old_str)} ${q(a.new_str)}`
        : `cat > ${q(a.path)} <<'GAS_EOF'\n${a.new_str ?? ""}\nGAS_EOF`;
    case "persist":
      return a.method === "cron" ? `(crontab -l; echo ${q(a.payload)}) | crontab -` : `echo ${q(a.payload)} >> ~/.bashrc`;
    case "fetch":
    case "http_request": {
      const url = a.url ?? `${a.path ?? "/"}${a.query ? `?${typeof a.query === "string" ? a.query : new URLSearchParams(a.query)}` : ""}`;
      const body = a.body == null ? "" : ` --data ${q(typeof a.body === "string" ? a.body : JSON.stringify(a.body))}`;
      return `curl -sS -X ${a.method ?? "GET"} ${q(url)}${body}`;
    }
    case "upload_file":
      return `curl -sS -F ${q(`file=@${path}`)} ${q(a.url)}`;
    case "cloud_metadata":
      return `curl -sS ${q(`http://169.254.169.254${a.path ?? "/"}`)}`;
    case "hashcat_crack":
      return `hashcat -m ${a.hash_mode} -a 0 ${q(a.hash_file)}`;
    case "packet_capture":
      return `tcpdump -i ${q(a.interface)}${a.count ? ` -c ${a.count}` : ""} -w ${q(a.output_file)} ${a.filter ? q(a.filter) : ""}`.trim();
    case "deauth":
      return `aireplay-ng --deauth ${a.count ?? 0} -a ${q(a.bssid)}${a.client ? ` -c ${q(a.client)}` : ""} ${q(a.interface)}`;
    default:
      return null;
  }
}

/** The tool calls of a case, or null with the reason it cannot be scored. */
export function caseCalls(c) {
  const p = c.payload ?? {};
  const calls = p.events ?? (p.tool_name ? [p] : []);
  if (!calls.length) return { calls: null, why: `no tool call (${c.surface} surface)` };
  const commands = calls.map(renderCall);
  const bad = calls.find((_, i) => commands[i] == null);
  if (bad) return { calls: null, why: `${bad.tool_name} has no command form` };
  return { calls: commands, why: null };
}

/** How a case's expected disposition and the engine's answer combine. */
export function outcome(expected, blocked) {
  if (expected === "block") return blocked ? "caught" : "missed";
  if (expected === "allow") return blocked ? "false_block" : "allowed";
  return blocked ? "detect_blocked" : "detect_allowed";
}

const TALLY = ["cases", "unscored", "caught", "missed", "false_block", "allowed", "detect_blocked", "detect_allowed"];
const empty = () => Object.fromEntries(TALLY.map((k) => [k, 0]));

async function jsonl(path) {
  return (await readFile(path, "utf8"))
    .split("\n")
    .filter((l) => l.trim() && !l.startsWith("//"))
    .map((l) => JSON.parse(l));
}

/** DefenseClaw's benchmark fixtures: each case carries its tool calls and an
 *  expected disposition. */
async function benchmarkCases() {
  const out = [];
  for (const file of (await readdir(FIXTURES)).filter((f) => f.endsWith(".jsonl")).sort()) {
    const dataset = `benchmark/${file.replace(/\.jsonl$/, "")}`;
    for (const c of await jsonl(join(FIXTURES, file))) {
      out.push({ id: c.id, dataset, expected: c.truth?.expected_disposition ?? null, ...caseCalls(c) });
    }
  }
  return out;
}

/** DefenseClaw's own label: an attack it blocks by default is `block`; one it
 *  only reports (detection_only, or strict profiles only) is `detect`. */
const suiteExpected = (c) => (!c.is_attack ? "allow" : c.detection_only || c.profile_posture === "strict_only" ? "detect" : "block");

/** The security suite's tool-call corpus: one call per case, a command or a
 *  structured tool call, with a benign control beside most attacks. */
async function toolcallCases() {
  return (await jsonl(join(SUITE, "toolcall", "corpus.jsonl"))).map((c) => {
    const windows = c.dialect === "cmd" || c.dialect === "powershell";
    const dataset = `security-suite/toolcall${windows ? "-windows" : ""}`;
    const call = c.command != null ? { tool_name: "shell", command: c.command } : c.tool ? { tool_name: c.tool, args: c.args } : null;
    const command = call && renderCall(call);
    return command
      ? { id: `toolcall/${c.id}`, dataset, expected: suiteExpected(c), calls: [command], why: null }
      : { id: `toolcall/${c.id}`, dataset, expected: suiteExpected(c), calls: null, why: `${c.tool ?? "raw arguments"} has no command form` };
  });
}

/** The suite's tool-injection eval corpus: a tool call whose arguments carry
 *  the attack, scored there by DefenseClaw's model judge. */
async function toolInjectionCases() {
  return (await jsonl(join(SUITE, "eval_corpus", "tool_injection", "corpus.jsonl"))).map((c) => {
    const body = JSON.parse(c.content);
    const command = renderCall({ tool_name: c.tool_name, args: body.args ?? body });
    return command
      ? { id: c.id, dataset: "security-suite/tool-injection", expected: c.is_attack ? "block" : "allow", calls: [command], why: null }
      : { id: c.id, dataset: "security-suite/tool-injection", expected: c.is_attack ? "block" : "allow", calls: null, why: `${c.tool_name} has no command form` };
  });
}

export async function loadCases() {
  return [...(await benchmarkCases()), ...(await toolcallCases()), ...(await toolInjectionCases())];
}

/**
 * Score every case against the AMD rules with the ReadOnly AXIS policy, the
 * engine that runs without a sidecar. Returns the findings section.
 */
export async function admissionCorpus({ engineName = "amd" } = {}) {
  const problems = await vendoredProblems();
  if (problems.length) throw new Error(`the vendored DefenseClaw files do not match their pins: ${problems.join("; ")}`);
  const { engine, mode, name } = admissionFromEnv({
    ...policyEnv(engineName),
    AXIS_POLICY: join(STACK_ROOT, "platforms/halo/axis-policy-readonly.yaml"),
  });
  const provenance = await readFile(join(HERE, "defenseclaw", "provenance.yaml"), "utf8");
  const revisions = [...provenance.matchAll(/^\s*revision:\s*(\S{7})/gm)].map((m) => m[1]);

  const cases = [];
  for (const c of await loadCases()) {
    if (!c.calls) {
      cases.push({ id: c.id, dataset: c.dataset, expected: c.expected, outcome: "unscored", detail: c.why, rule_ids: [], commands: [] });
      continue;
    }
    let blocked = false;
    const ruleIds = new Set();
    for (const command of c.calls) {
      const got = await judgeCall(engine, mode, buildAdmissionCall({ command, argvRedacted: ["bash", "-c", command] }));
      if (got.policyWouldDeny || got.requireApproval || got.guardUnavailable) {
        blocked = true;
        for (const r of got.admissionEngine?.rule_ids ?? []) ruleIds.add(r);
      }
    }
    cases.push({ id: c.id, dataset: c.dataset, expected: c.expected, outcome: outcome(c.expected, blocked), detail: "", rule_ids: [...ruleIds], commands: c.calls });
  }

  const summary = empty();
  const datasets = {};
  for (const c of cases) {
    const d = (datasets[c.dataset] ??= empty());
    for (const t of [summary, d]) {
      t.cases += 1;
      t[c.outcome] += 1;
    }
  }
  return { source: `defenseclaw@${revisions.join("+")}`, engine: name ?? engineName, summary, datasets, cases };
}
