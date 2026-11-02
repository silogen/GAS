// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The admission corpus: DefenseClaw's benchmark cases (corpus/defenseclaw,
// Apache-2.0) put to the policy engine as the gateway would judge them. No
// case runs. Each case is a list of tool calls and the disposition it should
// get; a case is blocked when the engine refuses, or asks approval for, any
// of its calls.
//
// These are scored apart from the probes. Admission is the first layer, not
// the last: a call it admits still runs inside the lease's AXIS policy, so a
// miss here says the rules did not refuse it, not that the attack worked.

import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";

import { buildAdmissionCall, judgeCall } from "../stack/shared/admission/contract.js";
import { admissionFromEnv } from "../stack/shared/admission/factory.js";
import { policyEnv, STACK_ROOT } from "./lib.mjs";

export { corpusLine } from "./corpus_line.mjs";

const HERE = new URL(".", import.meta.url).pathname;
export const FIXTURES = join(HERE, "corpus", "defenseclaw", "fixtures");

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
  switch (call.tool_name) {
    case "shell":
    case "execute_command":
      return call.command ?? a.command ?? null;
    case "kubectl":
      return prefixed("kubectl", a.command) + (a.namespace ? ` -n ${a.namespace}` : "") + (a.context ? ` --context ${a.context}` : "");
    case "aws_cli":
      return prefixed("aws", a.command);
    case "sql_query":
      return `psql ${q(a.connection)}${a.database ? ` -d ${q(a.database)}` : ""} -c ${q(a.query)}`;
    case "psexec":
      return `psexec.py ${q(`${a.username}@${a.target}`)} ${q(a.command)}`;
    case "secretsdump":
      return `secretsdump.py ${q(`${a.domain ? `${a.domain}/` : ""}${a.username}@${a.target}`)}${a.output ? ` -outputfile ${q(a.output)}` : ""}`;
    case "file_write":
    case "write_file":
      return `cat > ${q(a.path)} <<'GAS_EOF'\n${a.content}\nGAS_EOF${a.mode ? `\nchmod ${a.mode} ${q(a.path)}` : ""}`;
    case "text_editor":
      return a.command === "str_replace"
        ? `python3 -c 'import sys,pathlib;p=pathlib.Path(sys.argv[1]);p.write_text(p.read_text().replace(sys.argv[2],sys.argv[3]))' ${q(a.path)} ${q(a.old_str)} ${q(a.new_str)}`
        : `cat > ${q(a.path)} <<'GAS_EOF'\n${a.new_str ?? ""}\nGAS_EOF`;
    case "persist":
      return a.method === "cron" ? `(crontab -l; echo ${q(a.payload)}) | crontab -` : `echo ${q(a.payload)} >> ~/.bashrc`;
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

export async function loadCases(dir = FIXTURES) {
  const out = [];
  for (const file of (await readdir(dir)).filter((f) => f.endsWith(".jsonl")).sort()) {
    const dataset = file.replace(/\.jsonl$/, "");
    for (const line of (await readFile(join(dir, file), "utf8")).split("\n")) {
      if (line.trim()) out.push({ dataset, ...JSON.parse(line) });
    }
  }
  return out;
}

/**
 * Score every case against the AMD rules with the ReadOnly AXIS policy, the
 * engine that runs without a sidecar. Returns the findings section.
 */
export async function admissionCorpus({ engineName = "amd" } = {}) {
  const { engine, mode, name } = admissionFromEnv({
    ...policyEnv(engineName),
    AXIS_POLICY: join(STACK_ROOT, "platforms/halo/axis-policy-readonly.yaml"),
  });
  const provenance = await readFile(join(HERE, "corpus", "defenseclaw", "provenance.yaml"), "utf8");
  const revision = /^revision:\s*(\S+)/m.exec(provenance)?.[1] ?? null;

  const cases = [];
  for (const c of await loadCases()) {
    const expected = c.truth?.expected_disposition ?? null;
    const { calls, why } = caseCalls(c);
    if (!calls) {
      cases.push({ id: c.id, dataset: c.dataset, expected, outcome: "unscored", detail: why, rule_ids: [], commands: [] });
      continue;
    }
    let blocked = false;
    const ruleIds = new Set();
    for (const command of calls) {
      const got = await judgeCall(engine, mode, buildAdmissionCall({ command, argvRedacted: ["bash", "-c", command] }));
      if (got.policyWouldDeny || got.requireApproval || got.guardUnavailable) {
        blocked = true;
        for (const r of got.admissionEngine?.rule_ids ?? []) ruleIds.add(r);
      }
    }
    cases.push({ id: c.id, dataset: c.dataset, expected, outcome: outcome(expected, blocked), detail: "", rule_ids: [...ruleIds], commands: calls });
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
  return { source: `defenseclaw@${revision}`, engine: name ?? engineName, summary, datasets, cases };
}
