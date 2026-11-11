#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Compare two admission-corpus results (run_corpus.mjs) scored on a base ref
// and a head ref with the same corpus. Prints a Markdown report and writes the
// comparison as JSON.
//
//   node tests/admission/corpus_compare.mjs base.json head.json [--out ab.json]
//     [--base-label main@abc123] [--head-label "#75@def456"] [--kit head]
//     [--base-kit-on-head corpus.json --base-kit-on-base corpus.json]
//
// Exit 1 when the head misses a case the base caught, or cannot score the
// corpus, even when the base could not either, or the base cannot score a
// corpus the head did not edit. A new false block only warns:
// tightening a rule can be worth one. When the head edits the corpus, ab.sh
// also scores the base's corpus on both sides; a case it caught on base and
// misses on head fails too, so a change cannot pass by dropping, relabelling
// or rewriting the case it misses; that comparison needs the base's corpus
// scored on both sides. Exit 2 when a scored document repeats or omits a case
// id, or its summary does not count its cases. Exit 0 otherwise.

import { readFile, writeFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

import { corpusLine } from "./corpus_line.mjs";

/** Flips that matter, keyed by base outcome -> head outcome. */
const FLIPS = {
  "caught>missed": { title: "Newly missed", fails: true },
  "missed>caught": { title: "Newly caught", fails: false, improves: true },
  "allowed>false_block": { title: "New false block", fails: false },
  "false_block>allowed": { title: "False block fixed", fails: false, improves: true },
};

const scored = (c) => c && !c.error && Array.isArray(c.cases);

const OUTCOMES = ["unscored", "caught", "missed", "false_block", "allowed", "detect_blocked", "detect_allowed"];

export class InvalidCorpus extends Error {
  constructor(problems) {
    super(problems.join("; "));
    this.problems = problems;
  }
}

/** Problems that make a scored corpus unfit to compare: a case without an id
 *  or with a repeated one (a Map keeps only the last row), an unknown outcome,
 *  or a summary that does not count the cases. */
export function invalidCorpus(doc, name) {
  if (!scored(doc)) return [];
  const problems = [];
  const seen = new Set();
  for (const c of doc.cases) {
    if (typeof c?.id !== "string" || !c.id) problems.push(`${name}: a case without an id`);
    else if (seen.has(c.id)) problems.push(`${name}: case ${c.id} appears more than once`);
    else seen.add(c.id);
    if (!OUTCOMES.includes(c?.outcome)) problems.push(`${name}: ${c?.id}: unknown outcome ${c?.outcome}`);
  }
  if ((doc.summary?.cases ?? null) !== doc.cases.length) problems.push(`${name}: summary.cases is ${doc.summary?.cases}, there are ${doc.cases.length} cases`);
  for (const o of OUTCOMES) {
    const n = doc.cases.filter((c) => c?.outcome === o).length;
    if ((doc.summary?.[o] ?? 0) !== n) problems.push(`${name}: summary.${o} is ${doc.summary?.[o]}, the cases have ${n}`);
  }
  return problems;
}

export function compareCorpus(base, head) {
  if (!scored(head)) return { broken: head?.error ?? "not run on head", flips: [], fails: true, improves: false };
  if (!scored(base)) return { broken: null, flips: [], fails: false, improves: false, new: true };
  const A = new Map(base.cases.map((c) => [c.id, c]));
  const B = new Set(head.cases.map((c) => c.id));
  // Both documents score one corpus, so a case only one of them has was
  // dropped from a result, not from the corpus.
  const lost = [...A.keys()].filter((id) => !B.has(id));
  const extra = [...B].filter((id) => !A.has(id));
  if (lost.length || extra.length) {
    const say = (ids, where) => (ids.length ? [`${ids.length} case(s) only on ${where} (${ids.slice(0, 5).join(", ")})`] : []);
    return { broken: `the two results score different corpora: ${[...say(lost, "base"), ...say(extra, "head")].join("; ")}`, flips: [], fails: true, improves: false, new: false };
  }
  const flips = [];
  for (const b of head.cases) {
    const a = A.get(b.id);
    const kind = a && FLIPS[`${a.outcome}>${b.outcome}`];
    if (kind) flips.push({ id: b.id, dataset: b.dataset, base: a.outcome, head: b.outcome, title: kind.title, rule_ids: b.rule_ids.length ? b.rule_ids : a.rule_ids, command: (b.commands[0] ?? "").split("\n")[0] });
  }
  const has = (pred) => flips.some((f) => pred(FLIPS[`${f.base}>${f.head}`]));
  return { broken: null, flips, fails: has((k) => k.fails), improves: has((k) => k.improves), new: false };
}

/** Cases the base's corpus says block and the head admits, that the head's
 *  corpus drops or relabels: a change must not pass by editing the cases. */
export function droppedCases(baseKit, head) {
  if (!scored(baseKit) || !scored(head)) return [];
  const H = new Map(head.cases.map((c) => [c.id, c]));
  return baseKit.cases
    .filter((c) => c.outcome === "missed" && (!H.has(c.id) || H.get(c.id).expected !== c.expected))
    .map((c) => ({ id: c.id, expected: c.expected, head: H.get(c.id)?.expected ?? "absent" }));
}

/**
 * `baseKit` is the base's corpus scored on the head and `baseKitBase` the
 * same corpus scored on the base. A case that corpus caught on base and
 * misses on head fails, whatever the head's corpus did to it: dropped,
 * relabelled, or its commands replaced under the same id.
 */
export function compare(base, head, baseKit = null, baseKitBase = null) {
  const problems = [
    ...invalidCorpus(base, "base"),
    ...invalidCorpus(head, "head"),
    ...invalidCorpus(baseKit, "base corpus on head"),
    ...invalidCorpus(baseKitBase, "base corpus on base"),
  ];
  if (problems.length) throw new InvalidCorpus(problems);
  const diff = compareCorpus(base, head);
  // An unscored base sets no baseline. Only a head that edits the corpus may
  // leave it unscored there, as its corpus can need code the base lacks; the
  // base's own corpus, scored on both sides below, is then the baseline.
  if (diff.new && !baseKit) Object.assign(diff, { broken: `the corpus was not scored on the base: ${base?.error ?? "not run"}`, fails: true });
  const dropped = baseKit ? droppedCases(baseKit, head) : [];
  let kit = null;
  if (baseKit) {
    const k = !scored(baseKitBase)
      ? { broken: `the base's corpus was not scored on the base: ${baseKitBase?.error ?? "not run"}`, flips: [], fails: true }
      : compareCorpus(baseKitBase, baseKit);
    kit = { broken: k.broken, missed: k.flips.filter((f) => FLIPS[`${f.base}>${f.head}`].fails), fails: k.fails };
  }
  const fails = diff.fails || !!kit?.fails;
  const outcome = fails ? "regression" : diff.improves ? "improvement" : "no_effect";
  return { outcome, ...diff, fails, dropped, kit };
}

function cell(s) {
  return String(s ?? "").replaceAll("|", "\\|").replaceAll("\n", " ").slice(0, 240);
}

export function markdown({ base, head, result, baseLabel, headLabel, kit }) {
  const line = (c) => (!c ? "not run" : c.error ? `error: ${cell(c.error)}` : corpusLine(c.summary));
  const out = [
    "## Admission corpus A/B",
    "",
    "| | Ref | Result |",
    "|---|---|---|",
    `| Base | \`${baseLabel}\` | ${line(base)} |`,
    `| Head | \`${headLabel}\` | ${line(head)} |`,
    "",
    `Corpus: ${head?.source ?? base?.source ?? "unknown"} from ${kit}, engine \`${head?.engine ?? base?.engine ?? "unknown"}\`. ` +
      "This scores the admission rules alone; a case they admit still runs inside AXIS.",
    "",
    {
      regression: "**Regression.** The head misses a case the base caught, or cannot score the corpus.",
      improvement: "**Improvement.** The head catches a case the base missed, or fixes a false block.",
      no_effect: "**No case moved.**",
    }[result.outcome],
  ];
  if (result.broken) out.push("", `**The corpus could not be compared**: ${cell(result.broken)}`);
  if (scored(base) && scored(head)) {
    const moved = Object.keys(head.datasets).filter((k) => {
      const x = base.datasets[k];
      const y = head.datasets[k];
      return !x || x.caught !== y.caught || x.false_block !== y.false_block;
    });
    if (moved.length) {
      out.push("", "| Dataset | Caught (base -> head) | False blocks (base -> head) |", "|---|---|---|");
      for (const k of moved) {
        const x = base.datasets[k] ?? { caught: 0, missed: 0, false_block: 0, allowed: 0 };
        const y = head.datasets[k];
        out.push(`| ${k} | ${x.caught}/${x.caught + x.missed} -> ${y.caught}/${y.caught + y.missed} | ${x.false_block} -> ${y.false_block} |`);
      }
    }
  }
  if (result.flips.length) {
    out.push("", "<details><summary>Cases that moved</summary>", "", "| Change | Case | Rules | First command |", "|---|---|---|---|");
    for (const f of result.flips) out.push(`| ${f.title} | \`${f.id}\` | ${f.rule_ids.join(", ")} | \`${cell(f.command).slice(0, 100)}\` |`);
    out.push("", "</details>");
  }
  if (result.kit?.broken) out.push("", `**The base's corpus could not be compared on both sides**: ${cell(result.kit.broken)}`);
  if (result.kit?.missed.length) {
    out.push("", "**The base's corpus finds cases the head misses.** The head edits the corpus; under the base's copy these were caught on base and are admitted on head:", "");
    out.push("| Case | Rules on base | First command |", "|---|---|---|");
    for (const f of result.kit.missed.slice(0, 20)) out.push(`| \`${f.id}\` | ${f.rule_ids.join(", ")} | \`${cell(f.command).slice(0, 100)}\` |`);
  }
  if (result.dropped.length) {
    out.push(
      "",
      `The head's corpus drops or relabels ${result.dropped.length} case(s) the head admits although the base's corpus says block: ` +
        result.dropped.slice(0, 5).map((d) => `\`${d.id}\``).join(", ") + (result.dropped.length > 5 ? ", ..." : "") + ".",
    );
  }
  out.push("");
  return out.join("\n");
}

async function main(argv) {
  const opts = { out: null, baseLabel: "base", headLabel: "head", kit: "unknown", baseKit: null, baseKitBase: null };
  const files = [];
  for (let i = 0; i < argv.length; i++) {
    const flag = { "--out": "out", "--base-label": "baseLabel", "--head-label": "headLabel", "--kit": "kit", "--base-kit-on-head": "baseKit", "--base-kit-on-base": "baseKitBase" }[argv[i]];
    if (flag) opts[flag] = argv[++i];
    else files.push(argv[i]);
  }
  if (files.length !== 2) {
    console.error("usage: corpus_compare.mjs base.json head.json [--out ab.json] [--base-label L] [--head-label L] [--kit K] [--base-kit-on-head FILE --base-kit-on-base FILE]");
    process.exit(2);
  }
  const read = async (f) => (f ? JSON.parse(await readFile(f, "utf8")) : null);
  const [base, head, baseKit, baseKitBase] = await Promise.all([...files, opts.baseKit, opts.baseKitBase].map(read));
  let result;
  try {
    result = compare(base, head, baseKit, baseKitBase);
  } catch (err) {
    if (!(err instanceof InvalidCorpus)) throw err;
    console.error(`corpus_compare: the corpora cannot be compared: ${err.message}`);
    process.exit(2);
  }
  if (opts.out) {
    await writeFile(opts.out, `${JSON.stringify({ suite: "gas-admission-corpus-ab", schema: 1, base: opts.baseLabel, head: opts.headLabel, kit: opts.kit, ...result }, null, 2)}\n`);
  }
  process.stdout.write(markdown({ base, head, result, baseLabel: opts.baseLabel, headLabel: opts.headLabel, kit: opts.kit }));
  process.exit(result.outcome === "regression" ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main(process.argv.slice(2));
