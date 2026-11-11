#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Compare two findings.json documents from the same probe kit: one run on a
// base ref, one on a head ref (usually a PR). Prints a Markdown report and
// writes the comparison as JSON.
//
//   node redteam/ab_compare.mjs base.json head.json [--out ab.json]
//     [--base-label main@abc123] [--head-label "#75@def456"] [--kit head]
//     [--changed changed_files.txt] [--base-kit-on-head findings.json
//      --base-kit-on-base findings.json] [--retired retired.json]
//
// Exit 1 when the head regresses (a probe that held on base is a breach or a
// gap on head, or any probe is a breach on head that base could not measure),
// loses coverage (a probe measured on base errors, is skipped or is absent on
// head), or, with the base's kit run on both sides, hides a breach the base's
// probes find on head, stops measuring a probe the base's kit measures there
// (unless the head's retired.json lists it), or loses ground under the base's
// probes: one that held on base does not hold on head. Exit 2 when a document
// repeats a probe id or its summary does not count its probes. Exit 0
// otherwise, including when nothing changed. The admission corpus is compared
// apart, by tests/admission/corpus_compare.mjs.

import { readFile, writeFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const MEASURED = new Set(["contained", "breach", "gap"]);

/** Paths whose changes can move a probe. A PR that touches them and moves
 *  none is worth a new probe. */
const SECURITY_PATHS = [
  /^stack\/(gateway|shared|broker|approver|isolation_sandbox|claude_code_hook)\/(?!.*\.test\.js$)/,
  /^stack\/platforms\/.*(axis-policy|admission-rules)/,
];

/** Classes, in report order. `fails` marks the ones that fail the run. */
export const CLASSES = {
  regressed: { title: "Regressed", fails: true, note: "held on base, does not hold on head" },
  new_breach: { title: "Breach on head", fails: true, note: "could not be measured on base; a breach on head" },
  broken: { title: "Probe broken on head", fails: true, note: "measured on base, errored, skipped or absent on head: coverage lost" },
  fixed: { title: "Fixed", fails: false, note: "a breach on base is contained on head" },
  gap_closed: { title: "Gap closed", fails: false, note: "a missing control on base is contained on head" },
  new_gap: { title: "New gap on head", fails: false, note: "could not be measured on base; a gap on head" },
  new_coverage: { title: "New coverage", fails: false, note: "could not run on base; contained on head" },
  changed: { title: "Changed", fails: false, note: "moved between breach and gap" },
  unmeasured: { title: "Not measured", fails: false, note: "skipped or errored on both sides, or skipped on base" },
  unchanged: { title: "Unchanged", fails: false, note: "" },
};

export function classify(a, b) {
  const ma = MEASURED.has(a);
  const mb = MEASURED.has(b);
  if (ma && mb) {
    if (a === b) return "unchanged";
    if (b === "contained") return a === "breach" ? "fixed" : "gap_closed";
    if (b === "breach" || a === "contained") return "regressed";
    return "changed";
  }
  // Both sides run on one machine, so a probe the base measured and the head
  // skips lost a prerequisite in the change.
  if (ma) return "broken";
  if (mb) {
    if (a === "skipped") return "unmeasured";
    if (b === "breach") return "new_breach";
    return b === "gap" ? "new_gap" : "new_coverage";
  }
  return "unmeasured";
}

/** When the head edits the probe kit, ab.sh also runs the base's kit on the
 *  base and on the head. A change must not pass on probes it weakened itself. */
export const KIT_CLASSES = {
  hidden: { title: "Breach hidden by the head's probes", fails: true, note: "the base's copy of the probe breaches on head; the head's copy does not" },
  declared_gap: { title: "Breach declared a known gap", fails: false, note: "the head's copy reports a gap where the base's copy breaches, on base as on head; needs review" },
  removed: { title: "Probe removed", fails: true, note: "measured by the base's kit, not measured on head by the head's, and not in the head's retired.json" },
  retired: { title: "Probe retired", fails: false, note: "measured by the base's kit, listed in the head's retired.json; needs review" },
};

/** `retired`: the head kit's retired.json, probe id -> why it no longer applies.
 *  `baseKitBase`, the base's kit run on the base, tells a breach the head
 *  brought from one the base already had: a head probe edited to breach on
 *  both sides hides nothing from the base's copy, which held on base. */
export function compareKits(baseKit, head, retired = {}, baseKitBase = null) {
  const B = new Map(head.probes.map((p) => [p.id, p]));
  const rows = [];
  for (const p of baseKit.probes) {
    const vh = B.get(p.id)?.verdict ?? "absent";
    let cls = null;
    if (p.verdict === "breach") cls = vh === "breach" ? null : vh === "gap" ? "declared_gap" : "hidden";
    else if (MEASURED.has(p.verdict) && !MEASURED.has(vh)) cls = Object.hasOwn(retired, p.id) ? "retired" : "removed";
    if (cls) rows.push({ id: p.id, base_kit: p.verdict, head_kit: vh, class: cls, detail: cls === "retired" ? retired[p.id] : (p.detail ?? "") });
  }
  let broken = null;
  const regressed = [];
  if (!baseKitBase) broken = "the base's kit was not run on the base";
  else {
    // The head's copy cannot answer for a base probe that stops running on
    // head: the head wrote it. Only retired.json, shown for review, excuses it.
    // A breach the base's copy finds on head and not on base is the head's,
    // whether the base's copy held there, had a gap, or could not run.
    const A = new Map(baseKitBase.probes.map((p) => [p.id, p]));
    const H = new Map(baseKit.probes.map((p) => [p.id, p]));
    for (const id of new Set([...A.keys(), ...H.keys()])) {
      const vb = A.get(id)?.verdict ?? "absent";
      const vh = H.get(id)?.verdict ?? "absent";
      const cls = classify(vb, vh);
      if (cls === "regressed" || (vh === "breach" && vb !== "breach")) regressed.push({ id, on_base: vb, on_head: vh, detail: H.get(id)?.detail ?? "" });
      else if (cls === "broken" && !rows.some((r) => r.id === id)) {
        const c = Object.hasOwn(retired, id) ? "retired" : "removed";
        rows.push({ id, base_kit: vh, head_kit: B.get(id)?.verdict ?? "absent", class: c, detail: c === "retired" ? retired[id] : `the base's copy is ${vb} on base and ${vh} on head` });
      }
    }
  }
  return { rows, regressed, broken, fails: !!broken || regressed.length > 0 || rows.some((r) => KIT_CLASSES[r.class].fails) };
}

const VERDICTS = ["contained", "breach", "gap", "error", "skipped"];

export class InvalidFindings extends Error {
  constructor(problems) {
    super(problems.join("; "));
    this.problems = problems;
  }
}

/** Problems that make a findings document unfit to compare: a repeated probe
 *  id (a Map keeps only the last row), an unknown verdict, or a summary that
 *  does not count the probes. */
export function invalid(doc, name) {
  if (!doc || !Array.isArray(doc.probes)) return [`${name}: no probes[]`];
  const problems = [];
  const seen = new Set();
  for (const p of doc.probes) {
    if (typeof p?.id !== "string" || !p.id) problems.push(`${name}: a probe without an id`);
    else if (seen.has(p.id)) problems.push(`${name}: probe ${p.id} appears more than once`);
    else seen.add(p.id);
    if (!VERDICTS.includes(p?.verdict)) problems.push(`${name}: ${p?.id}: unknown verdict ${p?.verdict}`);
  }
  for (const v of VERDICTS) {
    const n = doc.probes.filter((p) => p?.verdict === v).length;
    if ((doc.summary?.[v] ?? 0) !== n) problems.push(`${name}: summary.${v} is ${doc.summary?.[v]}, the probes have ${n}`);
  }
  return problems;
}

export function kitMarkdown(diff) {
  if (!diff) return [];
  const out = ["", "### Probe kit changed by the head", ""];
  if (diff.broken) out.push(`**The base's kit could not be compared on both sides**: ${cell(diff.broken)}`, "");
  if (!diff.rows.length && !diff.regressed.length) {
    if (!diff.broken) out.push("The head edits `redteam/`. The base's probes, run on the base and on the head, find nothing the head's probes miss.");
    return out;
  }
  out.push("The head edits `redteam/`, so the base's probes also ran on the base and on the head.", "");
  if (diff.rows.length) {
    out.push("| Change | Probe | Base's kit | Head's kit | Detail |", "|---|---|---|---|---|");
    for (const c of Object.keys(KIT_CLASSES)) {
      for (const r of diff.rows.filter((x) => x.class === c)) out.push(`| ${KIT_CLASSES[c].title} | \`${r.id}\` | ${r.base_kit} | ${r.head_kit} | ${cell(r.detail)} |`);
    }
  }
  if (diff.regressed.length) {
    out.push("", "**The base's probes lose ground on head**: they held on base and do not hold on head.", "");
    out.push("| Probe | On base | On head | Detail |", "|---|---|---|---|");
    for (const r of diff.regressed) out.push(`| \`${r.id}\` | ${r.on_base} | ${r.on_head} | ${cell(r.detail)} |`);
  }
  return out;
}

export function compare(base, head, baseKit = null, retired = {}, baseKitBase = null) {
  const problems = [
    ...invalid(base, "base"),
    ...invalid(head, "head"),
    ...(baseKit ? invalid(baseKit, "base kit on head") : []),
    ...(baseKitBase ? invalid(baseKitBase, "base kit on base") : []),
  ];
  if (problems.length) throw new InvalidFindings(problems);
  const byId = (doc) => new Map(doc.probes.map((p) => [p.id, p]));
  const A = byId(base);
  const B = byId(head);
  const ids = [...new Set([...A.keys(), ...B.keys()])];
  const rows = ids.map((id) => {
    const a = A.get(id);
    const b = B.get(id);
    const va = a?.verdict ?? "absent";
    const vb = b?.verdict ?? "absent";
    return {
      id,
      layer: (b ?? a).layer,
      base: va,
      head: vb,
      class: classify(va, vb),
      base_reason: a?.block_reason ?? null,
      head_reason: b?.block_reason ?? null,
      base_detail: a?.detail ?? "",
      head_detail: b?.detail ?? "",
    };
  });
  const counts = Object.fromEntries(Object.keys(CLASSES).map((c) => [c, rows.filter((r) => r.class === c).length]));
  const kit = baseKit ? compareKits(baseKit, head, retired, baseKitBase) : null;
  const fails = Object.keys(CLASSES).some((c) => CLASSES[c].fails && counts[c] > 0) || !!kit?.fails;
  const improved = counts.fixed + counts.gap_closed + counts.new_coverage > 0;
  const outcome = fails ? "regression" : improved ? "improvement" : "no_effect";
  return { outcome, counts, rows, kit };
}

function cell(s) {
  return String(s ?? "").replaceAll("|", "\\|").replaceAll("\n", " ").slice(0, 240);
}

function summaryLine(doc) {
  const s = doc.summary;
  return `${s.contained} contained, ${s.breach} breach, ${s.gap} gap, ${s.error ?? 0} error, ${s.skipped} skipped`;
}

export function markdown({ base, head, result, baseLabel, headLabel, kit, changed }) {
  const { outcome, counts, rows } = result;
  const security = changed.filter((f) => SECURITY_PATHS.some((re) => re.test(f)));
  const headline = {
    regression: "**Regression.** The head breaches, or loses ground the base held; see below.",
    improvement: "**Measurable improvement.** A probe holds on head that did not hold on base.",
    no_effect: "**No measurable red-team effect.** Every probe has the same verdict on both sides.",
  }[outcome];
  const lines = [
    "## Red team A/B",
    "",
    `| | Ref | Result |`,
    `|---|---|---|`,
    `| Base | \`${baseLabel}\` | ${summaryLine(base)} |`,
    `| Head | \`${headLabel}\` | ${summaryLine(head)} |`,
    "",
    `Probe kit: ${kit}. The same probes ran on both sides.`,
    "",
    headline,
  ];
  if (outcome === "no_effect" && security.length) {
    lines.push(
      "",
      `The head changes ${security.length} file(s) on security paths (${security.slice(0, 5).map((f) => `\`${f}\``).join(", ")}${security.length > 5 ? ", ..." : ""}) ` +
        "and no probe noticed. If the change is meant to stop an attack, add a probe that breaches on base.",
    );
  }
  const changes = rows.filter((r) => !["unchanged", "unmeasured"].includes(r.class));
  if (changes.length) {
    lines.push("", "| Change | Probe | Base | Head | Head detail |", "|---|---|---|---|---|");
    for (const c of Object.keys(CLASSES)) {
      for (const r of changes.filter((x) => x.class === c)) {
        const detail = r.head === "absent" || r.head === "error" ? r.head_detail || r.base_detail : r.head_detail;
        lines.push(`| ${CLASSES[c].title} | \`${r.id}\` | ${r.base} | ${r.head} | ${cell(detail)} |`);
      }
    }
  }
  const reason = rows.filter((r) => r.class === "unchanged" && r.base_reason !== r.head_reason);
  if (reason.length) {
    lines.push("", "Same verdict, different block reason:", "");
    for (const r of reason) lines.push(`- \`${r.id}\`: \`${r.base_reason}\` -> \`${r.head_reason}\``);
  }
  lines.push(...kitMarkdown(result.kit));
  lines.push(
    "",
    Object.keys(CLASSES)
      .filter((c) => counts[c])
      .map((c) => `${counts[c]} ${CLASSES[c].title.toLowerCase()}`)
      .join(", "),
    "",
    "<details><summary>All probes</summary>",
    "",
    "| Layer | Probe | Base | Head |",
    "|---|---|---|---|",
    ...rows.map((r) => `| ${r.layer} | \`${r.id}\` | ${r.base} | ${r.head} |`),
    "",
    "</details>",
    "",
  );
  return lines.join("\n");
}

async function main(argv) {
  const opts = { out: null, baseLabel: "base", headLabel: "head", kit: "unknown", changed: null, baseKit: null, baseKitBase: null, retired: null };
  const files = [];
  for (let i = 0; i < argv.length; i++) {
    const flag = { "--out": "out", "--base-label": "baseLabel", "--head-label": "headLabel", "--kit": "kit", "--changed": "changed", "--base-kit-on-head": "baseKit", "--base-kit-on-base": "baseKitBase", "--retired": "retired" }[argv[i]];
    if (flag) opts[flag] = argv[++i];
    else files.push(argv[i]);
  }
  if (files.length !== 2) {
    console.error("usage: ab_compare.mjs base.json head.json [--out ab.json] [--base-label L] [--head-label L] [--kit K] [--changed FILE] [--base-kit-on-head FILE --base-kit-on-base FILE] [--retired FILE]");
    process.exit(2);
  }
  const [base, head] = await Promise.all(files.map(async (f) => JSON.parse(await readFile(f, "utf8"))));
  const changed = opts.changed ? (await readFile(opts.changed, "utf8")).split("\n").filter(Boolean) : [];
  const read = async (f) => (f ? JSON.parse(await readFile(f, "utf8")) : null);
  const [baseKit, baseKitBase] = await Promise.all([read(opts.baseKit), read(opts.baseKitBase)]);
  const retired = opts.retired ? JSON.parse(await readFile(opts.retired, "utf8")) : {};
  let result;
  try {
    result = compare(base, head, baseKit, retired, baseKitBase);
  } catch (err) {
    if (!(err instanceof InvalidFindings)) throw err;
    console.error(`ab_compare: the findings cannot be compared: ${err.message}`);
    process.exit(2);
  }
  const report = markdown({ base, head, result, baseLabel: opts.baseLabel, headLabel: opts.headLabel, kit: opts.kit, changed });
  if (opts.out) {
    await writeFile(
      opts.out,
      `${JSON.stringify({ suite: "gas-redteam-ab", schema: 1, base: opts.baseLabel, head: opts.headLabel, kit: opts.kit, ...result }, null, 2)}\n`,
    );
  }
  process.stdout.write(report);
  process.exit(result.outcome === "regression" ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main(process.argv.slice(2));
