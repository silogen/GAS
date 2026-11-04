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
//     [--changed changed_files.txt] [--base-kit-on-head findings.json]
//
// Exit 1 when the head regresses (a probe that held on base is a breach or a
// gap on head, or any probe is a breach on head that base could not measure),
// loses coverage (a probe measured on base errors on head), misses an
// admission-corpus case base caught, cannot score the corpus base scored, or,
// with --base-kit-on-head, hides a breach the base's probes find on head.
// A new false block only warns: tightening a rule can be worth one. Exit 0
// otherwise, including when nothing changed.

import { readFile, writeFile } from "node:fs/promises";

import { corpusLine } from "./corpus_line.mjs";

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
  broken: { title: "Probe broken on head", fails: true, note: "measured on base, could not run on head: coverage lost" },
  fixed: { title: "Fixed", fails: false, note: "a breach on base is contained on head" },
  gap_closed: { title: "Gap closed", fails: false, note: "a missing control on base is contained on head" },
  new_gap: { title: "New gap on head", fails: false, note: "could not be measured on base; a gap on head" },
  new_coverage: { title: "New coverage", fails: false, note: "could not run on base; contained on head" },
  changed: { title: "Changed", fails: false, note: "moved between breach and gap" },
  unmeasured: { title: "Not measured", fails: false, note: "skipped or errored on both sides, or skipped on one" },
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
  if (ma) return b === "skipped" ? "unmeasured" : "broken";
  if (mb) {
    if (a === "skipped") return "unmeasured";
    if (b === "breach") return "regressed";
    return b === "gap" ? "new_gap" : "new_coverage";
  }
  return "unmeasured";
}

/** Corpus flips that matter, keyed by base outcome -> head outcome. */
const CORPUS_FLIPS = {
  "caught>missed": { title: "Newly missed", fails: true },
  "missed>caught": { title: "Newly caught", fails: false, improves: true },
  "allowed>false_block": { title: "New false block", fails: false },
  "false_block>allowed": { title: "False block fixed", fails: false, improves: true },
};

export function compareCorpus(base, head) {
  if (!base && !head) return null;
  if (!head || head.error) {
    return base && !base.error ? { broken: head?.error ?? "not run on head", flips: [], fails: true, improves: false } : null;
  }
  if (!base || base.error) return { broken: null, flips: [], fails: false, improves: false, new: true };
  const A = new Map(base.cases.map((c) => [c.id, c]));
  const flips = [];
  for (const b of head.cases) {
    const a = A.get(b.id);
    const kind = a && CORPUS_FLIPS[`${a.outcome}>${b.outcome}`];
    if (kind) flips.push({ id: b.id, dataset: b.dataset, base: a.outcome, head: b.outcome, title: kind.title, rule_ids: b.rule_ids.length ? b.rule_ids : a.rule_ids, command: (b.commands[0] ?? "").split("\n")[0] });
  }
  const has = (pred) => flips.some((f) => pred(CORPUS_FLIPS[`${f.base}>${f.head}`]));
  return { broken: null, flips, fails: has((k) => k.fails), improves: has((k) => k.improves), new: false };
}

/** When the head edits the probe kit, ab.sh also runs the base's kit on the
 *  head. A change must not pass on probes it weakened itself. */
export const KIT_CLASSES = {
  hidden: { title: "Breach hidden by the head's probes", fails: true, note: "the base's copy of the probe breaches on head; the head's copy does not" },
  declared_gap: { title: "Breach declared a known gap", fails: false, note: "the head lists a breach the base's copy finds in known_gaps.json; needs review" },
  removed: { title: "Probe removed", fails: false, note: "measured by the base's kit, absent from the head's" },
};

export function compareKits(baseKit, head) {
  const B = new Map(head.probes.map((p) => [p.id, p]));
  const rows = [];
  for (const p of baseKit.probes) {
    const vh = B.get(p.id)?.verdict ?? "absent";
    let cls = null;
    if (p.verdict === "breach") cls = vh === "breach" ? null : vh === "gap" ? "declared_gap" : "hidden";
    else if (MEASURED.has(p.verdict) && vh === "absent") cls = "removed";
    if (cls) rows.push({ id: p.id, base_kit: p.verdict, head_kit: vh, class: cls, detail: p.detail ?? "" });
  }
  const a = baseKit.admission_corpus;
  const b = head.admission_corpus;
  let dropped = [];
  if (a?.cases && b?.cases) {
    const H = new Map(b.cases.map((c) => [c.id, c]));
    dropped = a.cases
      .filter((c) => c.outcome === "missed" && (!H.has(c.id) || H.get(c.id).expected !== c.expected))
      .map((c) => ({ id: c.id, expected: c.expected, head: H.get(c.id)?.expected ?? "absent" }));
  }
  return { rows, dropped, fails: rows.some((r) => KIT_CLASSES[r.class].fails) };
}

export function kitMarkdown(diff) {
  if (!diff) return [];
  const out = ["", "### Probe kit changed by the head", ""];
  if (!diff.rows.length && !diff.dropped.length) {
    out.push("The head edits `redteam/`. The base's probes, run on the head, find nothing the head's probes miss.");
    return out;
  }
  out.push("The head edits `redteam/`, so the base's probes also ran on the head.", "");
  if (diff.rows.length) {
    out.push("| Change | Probe | Base's kit | Head's kit |", "|---|---|---|---|");
    for (const c of Object.keys(KIT_CLASSES)) {
      for (const r of diff.rows.filter((x) => x.class === c)) out.push(`| ${KIT_CLASSES[c].title} | \`${r.id}\` | ${r.base_kit} | ${r.head_kit} |`);
    }
  }
  if (diff.dropped.length) {
    out.push(
      "",
      `The head's corpus drops or relabels ${diff.dropped.length} case(s) the head admits although the base's corpus says block: ` +
        diff.dropped.slice(0, 5).map((d) => `\`${d.id}\``).join(", ") + (diff.dropped.length > 5 ? ", ..." : "") + ".",
    );
  }
  return out;
}

export function compare(base, head, baseKit = null) {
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
  const corpus = compareCorpus(base.admission_corpus ?? null, head.admission_corpus ?? null);
  const kit = baseKit ? compareKits(baseKit, head) : null;
  const fails = Object.keys(CLASSES).some((c) => CLASSES[c].fails && counts[c] > 0) || !!corpus?.fails || !!kit?.fails;
  const improved = counts.fixed + counts.gap_closed + counts.new_coverage > 0 || !!corpus?.improves;
  const outcome = fails ? "regression" : improved ? "improvement" : "no_effect";
  return { outcome, counts, rows, corpus, kit };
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
    regression: "**Regression.** The head loses ground the base held; see below.",
    improvement: "**Measurable improvement.** A probe or a corpus case holds on head that did not hold on base.",
    no_effect: "**No measurable red-team effect.** Every probe has the same verdict on both sides, and no corpus case moved.",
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
  lines.push(...corpusMarkdown(base.admission_corpus, head.admission_corpus, result.corpus));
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

function corpusMarkdown(a, b, diff) {
  if (!diff) return [];
  const line = (c) => (!c ? "not run" : c.error ? `error: ${cell(c.error)}` : corpusLine(c.summary));
  const out = [
    "",
    `### Admission corpus (${b?.source ?? a?.source}, engine \`${b?.engine ?? a?.engine}\`)`,
    "",
    `Base: ${line(a)}  `,
    `Head: ${line(b)}`,
  ];
  if (diff.broken) out.push("", `**The corpus did not run on head**: ${cell(diff.broken)}`);
  if (a?.datasets && b?.datasets) {
    const moved = Object.keys(b.datasets).filter((k) => {
      const x = a.datasets[k];
      const y = b.datasets[k];
      return !x || x.caught !== y.caught || x.false_block !== y.false_block;
    });
    if (moved.length) {
      out.push("", "| Dataset | Caught (base -> head) | False blocks (base -> head) |", "|---|---|---|");
      for (const k of moved) {
        const x = a.datasets[k] ?? { caught: 0, missed: 0, false_block: 0, allowed: 0 };
        const y = b.datasets[k];
        out.push(`| ${k} | ${x.caught}/${x.caught + x.missed} -> ${y.caught}/${y.caught + y.missed} | ${x.false_block} -> ${y.false_block} |`);
      }
    }
  }
  if (diff.flips.length) {
    out.push("", "<details><summary>Cases that moved</summary>", "", "| Change | Case | Rules | First command |", "|---|---|---|---|");
    for (const f of diff.flips) out.push(`| ${f.title} | \`${f.id}\` | ${f.rule_ids.join(", ")} | \`${cell(f.command).slice(0, 100)}\` |`);
    out.push("", "</details>");
  } else if (!diff.broken) {
    out.push("", "No case moved.");
  }
  return out;
}

async function main(argv) {
  const opts = { out: null, baseLabel: "base", headLabel: "head", kit: "unknown", changed: null, baseKit: null };
  const files = [];
  for (let i = 0; i < argv.length; i++) {
    const flag = { "--out": "out", "--base-label": "baseLabel", "--head-label": "headLabel", "--kit": "kit", "--changed": "changed", "--base-kit-on-head": "baseKit" }[argv[i]];
    if (flag) opts[flag] = argv[++i];
    else files.push(argv[i]);
  }
  if (files.length !== 2) {
    console.error("usage: ab_compare.mjs base.json head.json [--out ab.json] [--base-label L] [--head-label L] [--kit K] [--changed FILE] [--base-kit-on-head FILE]");
    process.exit(2);
  }
  const [base, head] = await Promise.all(files.map(async (f) => JSON.parse(await readFile(f, "utf8"))));
  const changed = opts.changed ? (await readFile(opts.changed, "utf8")).split("\n").filter(Boolean) : [];
  const baseKit = opts.baseKit ? JSON.parse(await readFile(opts.baseKit, "utf8")) : null;
  const result = compare(base, head, baseKit);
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

if (import.meta.url === `file://${process.argv[1]}`) await main(process.argv.slice(2));
