#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The red team's monthly intake (redteam/README.md, "Intake"): what the
// watched sources published, against what the triage log already decided.
//
//   node redteam/intake/intake.mjs fetch [--month YYYY-MM] [--out DIR]
//       Lists what the sources in sources.json published in that month (the
//       month before this one by default) and decisions.json does not have:
//       DIR/issue.md, the body of the month's intake issue, DIR/title.txt and
//       DIR/new.json. DIR is redteam/artifacts/intake by default. GH_TOKEN,
//       when set, is sent to GitHub's API and nowhere else.
//   node redteam/intake/intake.mjs check
//       Checks classes.json and decisions.json against each other, against
//       the probes in redteam/layers/ and against known_gaps.json.
//   node redteam/intake/intake.mjs report [--month YYYY-MM] [--findings FILE]
//       Prints the month's report (this month by default): what was triaged
//       and decided, each class's status and planned probes, the listed gaps
//       and, with a findings.json, that run's verdicts.
//
// Exit 1 when check finds a problem, or when fetch could read none of the
// sources; a source it could not read is named in the issue. Exit 2 on a
// usage error.

import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const HERE = dirname(fileURLToPath(import.meta.url));
const REDTEAM = join(HERE, "..");

export const STATUSES = ["covered", "partial", "new", "gap", "out"];
export const DECISIONS = ["covered", "probe", "corpus", "later", "not-applicable", "private"];
export const SOURCES = ["advisory", "release", "commit", "paper", "post"];

const PROBE_ID = /^(entry|authority|outside|ledger|execution)\.[a-z0-9-]+$/;
const GHSA = /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/;
const CVE = /^CVE-\d{4}-\d{4,}$/;
const REPO = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const MONTH = /^\d{4}-(0[1-9]|1[0-2])$/;
const SEVERITY = new Set(["low", "medium", "high", "critical"]);
// GitHub refuses an issue body or comment over 65,536 characters.
const MAX_BODY = 60000;

export class UsageError extends Error {}

/** The calendar month `YYYY-MM` in UTC: `since` inclusive, `until` exclusive. */
export function monthWindow(month) {
  if (!MONTH.test(month ?? "")) throw new UsageError(`a month is YYYY-MM, not ${month}`);
  const [y, m] = month.split("-").map(Number);
  return { month, since: new Date(Date.UTC(y, m - 1, 1)), until: new Date(Date.UTC(y, m, 1)) };
}

export function previousMonth(now) {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1)).toISOString().slice(0, 7);
}

/** Third-party text as one plain line: no control, format or invisible
 *  characters (zero-width, bidi, tag, variation selectors), at most `max`. */
export function clean(text, max = 300) {
  const s = String(text ?? "")
    .replace(/[\p{Cc}\p{Zl}\p{Zp}]+/gu, " ")
    .replace(/[\p{Cf}\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/gu, "")
    .replace(/\s+/g, " ")
    .trim();
  const chars = [...s];
  return chars.length > max ? `${chars.slice(0, max - 1).join("")}…` : s;
}

/** Probe ids in the layers' sources: every `id: "<layer>.<name>"`. */
export function probeIdsIn(texts) {
  const ids = new Set();
  for (const text of texts) {
    for (const m of text.matchAll(/\bid:\s*"((?:entry|authority|outside|ledger|execution)\.[a-z0-9-]+)"/g)) ids.add(m[1]);
  }
  return ids;
}

const isHttps = (url) => {
  try {
    return new URL(url).protocol === "https:";
  } catch {
    return false;
  }
};

/**
 * What is wrong with the class map and the triage log, as sentences; empty
 * when nothing is. `probeIds` are the probes the layers define, `knownGaps`
 * is known_gaps.json.
 */
export function checkIntake({ classes, decisions, probeIds, knownGaps = {}, sources = null }) {
  const problems = [];
  for (const [name, c] of Object.entries(classes)) {
    const at = `class ${name}`;
    const probes = c.probes ?? [];
    if (!/^[a-z0-9-]+$/.test(name)) problems.push(`${at}: the name is not lower-case words joined by dashes`);
    if (!c.label) problems.push(`${at}: no label`);
    if (!STATUSES.includes(c.status)) problems.push(`${at}: status ${c.status} is not one of ${STATUSES.join(", ")}`);
    for (const id of probes) {
      if (!probeIds.has(id)) problems.push(`${at}: probe ${id} is in no layer under redteam/layers/; rename or drop it here`);
    }
    for (const id of c.planned ?? []) {
      if (!PROBE_ID.test(id)) problems.push(`${at}: planned ${id} is not a probe id (<layer>.<name>)`);
      else if (probeIds.has(id)) problems.push(`${at}: planned probe ${id} exists now; move it to probes and update the status`);
    }
    if (["covered", "partial", "gap"].includes(c.status) && !probes.length) problems.push(`${at}: ${c.status}, but it names no probe`);
    if (["new", "out"].includes(c.status) && probes.length) problems.push(`${at}: ${c.status}, but ${probes.join(", ")} exercise it`);
    if (c.status === "gap" && !probes.some((id) => id in knownGaps)) {
      problems.push(`${at}: gap, but none of its probes is listed in redteam/known_gaps.json`);
    }
  }

  const seen = new Set();
  decisions.forEach((d, i) => {
    const at = `triage log entry ${i + 1} (${d.id ?? "no id"})`;
    const c = Object.hasOwn(classes, d.class ?? "") ? classes[d.class] : undefined;
    if (!d.id) problems.push(`${at}: no id`);
    else if (seen.has(d.id)) problems.push(`${at}: the id is already in the log`);
    seen.add(d.id);
    if (!SOURCES.includes(d.source)) problems.push(`${at}: source ${JSON.stringify(d.source)} is not one of ${SOURCES.join(", ")}`);
    if (d.source === "advisory" && !GHSA.test(d.id ?? "")) problems.push(`${at}: an advisory's id is its GHSA id`);
    if (d.cve !== undefined && !CVE.test(d.cve)) problems.push(`${at}: cve ${d.cve} is not a CVE id`);
    if (!d.title) problems.push(`${at}: no title`);
    if (d.url !== undefined && !isHttps(d.url)) problems.push(`${at}: url is not https`);
    if (!DATE.test(d.published ?? "")) problems.push(`${at}: published is not YYYY-MM-DD`);
    if (!DATE.test(d.read ?? "")) problems.push(`${at}: read is not YYYY-MM-DD`);
    else if (d.read < d.published) problems.push(`${at}: read before it was published`);
    if (!c) problems.push(`${at}: class ${JSON.stringify(d.class)} is not in classes.json`);
    if (!DECISIONS.includes(d.decision)) problems.push(`${at}: decision ${JSON.stringify(d.decision)} is not one of ${DECISIONS.join(", ")}`);
    if (d.decision === "covered" && c && !c.probes?.length) problems.push(`${at}: covered, but class ${d.class} names no probe`);
    if (d.probe !== undefined && !(probeIds.has(d.probe) || c?.planned?.includes(d.probe))) {
      problems.push(`${at}: probe ${d.probe} is neither in redteam/layers/ nor planned in class ${d.class}`);
    }
    if (d.decision === "probe" && d.probe === undefined && c && !c.planned?.length) {
      problems.push(`${at}: decision probe, but class ${d.class} plans none; name it in probe`);
    }
  });

  if (sources) {
    for (const key of ["advisories", "releases", "commits"]) {
      for (const repo of sources[key] ?? []) if (!REPO.test(repo)) problems.push(`sources ${key}: ${repo} is not owner/name`);
    }
    for (const q of sources.arxiv ?? []) if (!q.name || !q.query) problems.push(`sources arxiv: each query has a name and a query`);
    for (const f of sources.feeds ?? []) if (!f.name || !isHttps(f.url)) problems.push(`sources feeds: ${f.name ?? f.url} needs a name and an https url`);
  }
  return problems;
}

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };

function decode(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] !== "#") return ENTITIES[e.toLowerCase()] ?? m;
    const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
    return n > 0 && n <= 0x10ffff && !(n >= 0xd800 && n <= 0xdfff) ? String.fromCodePoint(n) : "";
  });
}

function element(body, name) {
  return new RegExp(`<${name}\\b[^>]*>([\\s\\S]*?)</${name}>`).exec(body)?.[1] ?? "";
}

// An element's text: CDATA as is, the rest decoded, markup dropped.
function text(raw) {
  const s = raw
    .split(/(<!\[CDATA\[[\s\S]*?\]\]>)/)
    .map((part, i) => (i % 2 ? part.slice(9, -3) : decode(part)))
    .join("");
  return clean(decode(s.replace(/<[^>]*>/g, " ")));
}

/** RSS items and Atom entries as `{ title, url, published }`. */
export function parseFeed(xml) {
  const out = [];
  for (const [, body] of xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/g)) {
    out.push({ title: text(element(body, "title")), url: text(element(body, "link")), published: text(element(body, "pubDate")) });
  }
  for (const [, body] of xml.matchAll(/<entry\b[^>]*>([\s\S]*?)<\/entry>/g)) {
    const href =
      /<link\b(?=[^>]*\brel="alternate")[^>]*\bhref="([^"]*)"/.exec(body) ?? /<link\b(?![^>]*\brel=)[^>]*\bhref="([^"]*)"/.exec(body);
    out.push({
      title: text(element(body, "title")),
      url: href ? decode(href[1]) : "",
      published: text(element(body, "published") || element(body, "updated")),
    });
  }
  return out;
}

/** arXiv API entries as `{ id, title, published }`, the id without its
 *  version. Throws the error arXiv returns for a query it cannot run. */
export function parseArxiv(xml) {
  const out = [];
  for (const [, body] of xml.matchAll(/<entry\b[^>]*>([\s\S]*?)<\/entry>/g)) {
    const id = text(element(body, "id"));
    if (/^https?:\/\/arxiv\.org\/api\/errors/.test(id)) throw new Error(`arXiv: ${text(element(body, "summary"))}`);
    const m = /^https?:\/\/arxiv\.org\/abs\/(\d{4}\.\d{4,5})(?:v\d+)?$/.exec(id);
    if (m) out.push({ id: m[1], title: text(element(body, "title")), published: text(element(body, "published")) });
  }
  return out;
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// How many pages a source is read to before the rest is named as not read.
const PAGES = 10;
const ARXIV_PAGE = 200;

/**
 * What the sources published in `window`, and the sources that could not be
 * read. `get(url, { github })` resolves to `{ status, text }`; `github` marks
 * a call to GitHub's API.
 */
export async function fetchSources({ sources, window, get, sleep = delay }) {
  const items = [];
  const failures = [];
  const inWindow = (when) => {
    const t = Date.parse(when ?? "");
    return t >= window.since.getTime() && t < window.until.getTime();
  };
  const day = (when) => new Date(Date.parse(when)).toISOString().slice(0, 10);
  const github = async (path) => {
    const res = await get(`https://api.github.com/${path}`, { github: true });
    if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
    return JSON.parse(res.text);
  };
  const githubUrl = (url, repo) => (isHttps(url) && url.toLowerCase().startsWith(`https://github.com/${repo.toLowerCase()}/`) ? url : undefined);
  const read = async (name, fn) => {
    try {
      await fn();
    } catch (err) {
      failures.push(`${name}: ${clean(err.message, 200)}`);
    }
  };

  for (const repo of sources.advisories ?? []) {
    await read(`${repo} advisories`, async () => {
      for (let page = 1; page <= PAGES; page++) {
        const list = await github(`repos/${repo}/security-advisories?state=published&sort=published&direction=desc&per_page=100&page=${page}`);
        for (const a of list) {
          if (!GHSA.test(a.ghsa_id ?? "") || !inWindow(a.published_at)) continue;
          items.push({
            id: a.ghsa_id,
            source: "advisory",
            repo,
            ...(CVE.test(a.cve_id ?? "") && { cve: a.cve_id }),
            ...(SEVERITY.has(a.severity) && { severity: a.severity }),
            published: day(a.published_at),
            title: clean(a.summary),
            url: `https://github.com/${repo}/security/advisories/${a.ghsa_id}`,
          });
        }
        if (list.length < 100 || !(Date.parse(list.at(-1).published_at) >= window.since.getTime())) return;
      }
      throw new Error(`more than ${PAGES * 100} advisories since the month began; read the first ${PAGES * 100}`);
    });
  }
  for (const repo of sources.releases ?? []) {
    await read(`${repo} releases`, async () => {
      // Newest first, by creation: stop at a page that ends before the month.
      for (let page = 1; page <= PAGES; page++) {
        const list = await github(`repos/${repo}/releases?per_page=100&page=${page}`);
        for (const r of list) {
          if (r.draft || !inWindow(r.published_at)) continue;
          const tag = clean(r.tag_name, 100);
          const url = githubUrl(r.html_url, repo);
          items.push({ id: `${repo}@${tag}`, source: "release", repo, published: day(r.published_at), title: clean(r.name) || tag, ...(url && { url }) });
        }
        const last = list.at(-1);
        if (list.length < 100 || !(Date.parse(last.created_at ?? last.published_at) >= window.since.getTime())) return;
      }
      throw new Error(`more than ${PAGES * 100} releases since the month began; read the first ${PAGES * 100}`);
    });
  }
  for (const repo of sources.commits ?? []) {
    await read(`${repo} commits`, async () => {
      for (let page = 1; page <= PAGES; page++) {
        const q = new URLSearchParams({ since: window.since.toISOString(), until: window.until.toISOString(), per_page: "100", page: String(page) });
        const list = await github(`repos/${repo}/commits?${q}`);
        for (const c of list) {
          const when = c.commit?.committer?.date;
          if (!/^[0-9a-f]{40}$/.test(c.sha ?? "") || !inWindow(when)) continue;
          const url = githubUrl(c.html_url, repo);
          items.push({ id: `${repo}@${c.sha.slice(0, 12)}`, source: "commit", repo, published: day(when), title: clean(c.commit.message?.split("\n")[0]), ...(url && { url }) });
        }
        if (list.length < 100) return;
      }
      throw new Error(`more than ${PAGES * 100} commits in the month; listed the first ${PAGES * 100}`);
    });
  }
  const stamp = (d) => d.toISOString().slice(0, 16).replace(/[-T:]/g, "");
  // arXiv asks API clients for no more than one request every three seconds.
  let arxivRequests = 0;
  for (const q of sources.arxiv ?? []) {
    await read(`arXiv ${q.name}`, async () => {
      const last = new Date(window.until.getTime() - 60000);
      for (let page = 0; page < PAGES; page++) {
        if (arxivRequests++) await sleep(3000);
        const params = new URLSearchParams({
          search_query: `(${q.query}) AND submittedDate:[${stamp(window.since)} TO ${stamp(last)}]`,
          sortBy: "submittedDate",
          sortOrder: "descending",
          start: String(page * ARXIV_PAGE),
          max_results: String(ARXIV_PAGE),
        });
        const res = await get(`https://export.arxiv.org/api/query?${params}`);
        if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
        for (const p of parseArxiv(res.text)) {
          if (!inWindow(p.published)) continue;
          items.push({ id: `arXiv:${p.id}`, source: "paper", published: day(p.published), title: p.title, url: `https://arxiv.org/abs/${p.id}`, query: q.name });
        }
        if ((res.text.match(/<entry\b/g) ?? []).length < ARXIV_PAGE) return;
      }
      throw new Error(`more than ${PAGES * ARXIV_PAGE} papers in the month; listed the first ${PAGES * ARXIV_PAGE}`);
    });
  }
  for (const f of sources.feeds ?? []) {
    await read(f.name, async () => {
      const host = new URL(f.url).hostname.replace(/^www\./, "");
      const res = await get(f.url);
      if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
      for (const p of parseFeed(res.text)) {
        if (!isHttps(p.url)) continue;
        // Serialized, so whitespace or markup in the feed's link cannot leave
        // the issue's Markdown link.
        const url = new URL(p.url);
        if (url.hostname.replace(/^www\./, "") !== host || !inWindow(p.published)) continue;
        items.push({ id: url.href, source: "post", published: day(p.published), title: p.title, url: url.href, feed: f.name });
      }
    });
  }
  const total = ["advisories", "releases", "commits", "arxiv", "feeds"].reduce((n, key) => n + (sources[key]?.length ?? 0), 0);
  return { items, failures, total };
}

/** Splits `items` into what the triage log does not have yet (`fresh`, each
 *  once) and what it has (`logged`), matching on id, CVE and URL. */
export function newItems(items, decisions) {
  const logged = new Set();
  for (const d of decisions) for (const key of [d.id, d.cve, d.url]) if (key) logged.add(key);
  const listed = new Set();
  const out = { fresh: [], logged: [] };
  for (const item of items) {
    const keys = [item.id, item.cve, item.url].filter(Boolean);
    if (keys.some((k) => logged.has(k))) out.logged.push(item);
    else if (!keys.some((k) => listed.has(k))) {
      keys.forEach((k) => listed.add(k));
      out.fresh.push(item);
    }
  }
  return out;
}

/** A triage log entry for `item`, with class, decision and read to fill in. */
export function logLine(item) {
  const { query, feed, ...entry } = item;
  return JSON.stringify({ ...entry, title: clean(entry.title), class: "", decision: "", read: "" });
}

const code = (s) => `\`${clean(s).replaceAll("`", "'") || "untitled"}\``;
const link = (label, url) => {
  if (!isHttps(url)) return label;
  return `[${label}](${new URL(url).href.replaceAll("(", "%28").replaceAll(")", "%29")})`;
};

function itemLine(x) {
  const where = {
    advisory: () => [link(x.id, x.url), x.repo, x.severity, x.cve],
    release: () => [link(x.repo, x.url)],
    commit: () => [link(x.repo, x.url)],
    paper: () => [link(x.id, x.url), x.query],
    post: () => [link(new URL(x.url).hostname, x.url), x.feed],
  }[x.source]();
  return `- [ ] ${code(x.title)} · ${[...where, x.published].filter(Boolean).join(" · ")}`;
}

const SECTIONS = [
  ["advisory", "Advisories", "Each one gets an entry in the triage log."],
  ["release", "Framework and benchmark releases", "Logged when one adds a technique or a task GAS should face."],
  ["commit", "Benchmark changes", "Logged like releases."],
  ["paper", "Papers", "Logged when one leads to a probe, a corpus case or a class change."],
  ["post", "Posts", "Logged like papers."],
];

/** The intake issue's body, in Markdown. Third-party titles are shown as
 *  code, so they cannot mention anyone, link anywhere or carry markup. */
export function issueBody({ window, fresh, logged = [], failures = [], total = 0 }) {
  const last = new Date(window.until.getTime() - 86400000).toISOString().slice(0, 10);
  const sorted = [...fresh].sort((a, b) => a.published.localeCompare(b.published) || a.id.localeCompare(b.id));
  const render = ({ entries, cap }) => {
    const lines = [
      `What the red team's sources (\`redteam/intake/sources.json\`) published from ${window.since.toISOString().slice(0, 10)} to ${last} that the triage log (\`redteam/intake/decisions.json\`) does not have yet. How to triage: \`redteam/README.md\`, "Intake"; the month's triage pull request closes this issue. Titles are the sources' own text, shown as code.`,
    ];
    if (!sorted.length) lines.push("", "Nothing new.");
    for (const [source, heading, note] of SECTIONS) {
      const xs = sorted.filter((x) => x.source === source);
      if (!xs.length) continue;
      lines.push("", `### ${heading} (${xs.length})`, "", note, "", ...xs.slice(0, cap).map(itemLine));
      if (xs.length > cap) lines.push(`- ${xs.length - cap} more in the run's \`new.json\``);
    }
    if (sorted.length && entries) {
      const bySection = SECTIONS.flatMap(([source]) => sorted.filter((x) => x.source === source));
      lines.push("", "<details><summary>Triage log entries: fill in class, decision and read</summary>", "", "```json", ...bySection.map((x) => `${logLine(x)},`), "```", "", "</details>");
    } else if (sorted.length) {
      lines.push("", "The triage log entries are in the run's `new.json`.");
    }
    if (logged.length) lines.push("", `Already in the triage log: ${logged.length}.`);
    if (failures.length) {
      lines.push("", `Could not read ${failures.length} of ${total} sources; run the workflow for ${window.month} again once they answer:`, "", ...failures.map((f) => `- ${code(f)}`));
    }
    return `${lines.join("\n")}\n`;
  };
  for (const opts of [{ entries: true, cap: Infinity }, { entries: false, cap: Infinity }, { entries: false, cap: 50 }]) {
    const body = render(opts);
    if (body.length <= MAX_BODY) return body;
  }
  return render({ entries: false, cap: 10 });
}

function tally(xs, key) {
  const counts = new Map();
  for (const x of xs) counts.set(x[key], (counts.get(x[key]) ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
}

const listed = (pairs) => pairs.map(([k, n]) => `${k} ${n}`).join(", ") || "none";
const ids = (xs) => xs.map((id) => `\`${id}\``).join(", ");

/** The month's report, in Markdown. Names no item: counts, classes and probe
 *  ids only, so it can be shared with what is still private left out. */
export function report({ month, classes, decisions, knownGaps = {}, findings = null }) {
  const read = decisions.filter((d) => d.read?.startsWith(month));
  const days = read
    .map((d) => Math.round((Date.parse(d.read) - Date.parse(d.published)) / 86400000))
    .filter(Number.isFinite)
    .sort((a, b) => a - b);
  const median = days.length % 2 ? days[(days.length - 1) / 2] : Math.round((days[days.length / 2 - 1] + days[days.length / 2]) / 2);
  const later = decisions.filter((d) => d.decision === "later");
  const lines = [
    `# Red team report, ${month}`,
    "",
    "## Intake",
    "",
    `Triaged this month: ${read.length} (${listed(tally(read, "source"))}). Decisions: ${listed(tally(read, "decision"))}.`,
  ];
  if (days.length) lines.push(`Median ${median} days from publication to triage.`);
  lines.push(`Still to decide in the whole log: ${later.length}${later.length ? ` (${listed(tally(later, "class"))})` : ""}.`);

  const inClass = (name, xs) => xs.filter((d) => d.class === name).length;
  const rows = Object.entries(classes).sort((a, b) => inClass(b[0], decisions) - inClass(a[0], decisions) || a[0].localeCompare(b[0]));
  lines.push(
    "",
    "## Classes",
    "",
    "| Class | Status | Logged | This month | Probes | Planned |",
    "|---|---|---|---|---|---|",
    ...rows.map(
      ([name, c]) =>
        `| \`${name}\` ${String(c.label).replaceAll("|", "\\|")} | ${c.status} | ${inClass(name, decisions)} | ${inClass(name, read)} | ${(c.probes ?? []).length} | ${ids(c.planned ?? [])} |`,
    ),
  );

  const gaps = Object.keys(knownGaps);
  lines.push("", "## Known gaps", "", `${gaps.length} listed in \`redteam/known_gaps.json\`${gaps.length ? `: ${ids(gaps)}` : ""}.`);

  if (findings) {
    const probes = findings.probes ?? [];
    const by = (v) => probes.filter((p) => p.verdict === v).map((p) => p.id);
    lines.push("", `## Run (${findings.ran_at ?? "no date"})`, "", `${["contained", "breach", "gap", "error", "skipped"].map((v) => `${v} ${by(v).length}`).join(", ")}.`);
    if (by("breach").length) lines.push(`Breach: ${ids(by("breach"))}.`);
    const unlisted = by("gap").filter((id) => !(id in knownGaps));
    if (unlisted.length) lines.push(`Gap not in known_gaps.json: ${ids(unlisted)}.`);
    const closed = gaps.filter((id) => probes.some((p) => p.id === id && p.verdict === "contained"));
    if (closed.length) lines.push(`Listed gap now contained: ${ids(closed)}.`);
    if (by("error").length) lines.push(`Error: ${ids(by("error"))}.`);
  }
  return `${lines.join("\n")}\n`;
}

async function probeIds() {
  const dir = join(REDTEAM, "layers");
  const files = (await readdir(dir)).filter((f) => f.endsWith(".mjs")).sort();
  return probeIdsIn(await Promise.all(files.map((f) => readFile(join(dir, f), "utf8"))));
}

function httpGet(token) {
  return async (url, { github = false } = {}) => {
    const headers = { "user-agent": "silogen-gas-redteam-intake" };
    if (github) {
      Object.assign(headers, { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" });
      if (token) headers.authorization = `Bearer ${token}`;
    }
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(30000) });
    return { status: res.status, text: await res.text() };
  };
}

const USAGE = "usage: intake.mjs fetch [--month YYYY-MM] [--out DIR] | check | report [--month YYYY-MM] [--findings FILE]";

async function main(argv) {
  const [command, ...rest] = argv;
  let opts;
  try {
    ({ values: opts } = parseArgs({ args: rest, options: { month: { type: "string" }, out: { type: "string" }, findings: { type: "string" } } }));
    if (!["fetch", "check", "report"].includes(command)) throw new UsageError(`no command ${command ?? ""}`);
    if (opts.month !== undefined) monthWindow(opts.month);
  } catch (err) {
    console.error(`intake: ${err.message}\n${USAGE}`);
    process.exit(2);
  }
  const json = async (f) => JSON.parse(await readFile(f, "utf8"));
  const [classes, decisions, knownGaps, sources] = await Promise.all(
    ["classes.json", "decisions.json", "../known_gaps.json", "sources.json"].map((f) => json(join(HERE, f))),
  );

  if (command === "check") {
    const problems = checkIntake({ classes, decisions, probeIds: await probeIds(), knownGaps, sources });
    for (const p of problems) console.error(`intake: ${p}`);
    if (problems.length) process.exit(1);
    console.log(`intake: ${Object.keys(classes).length} classes and ${decisions.length} triage log entries agree with the probes`);
    return;
  }

  if (command === "report") {
    const findings = opts.findings ? await json(opts.findings) : null;
    process.stdout.write(report({ month: opts.month ?? new Date().toISOString().slice(0, 7), classes, decisions, knownGaps, findings }));
    return;
  }

  const window = monthWindow(opts.month ?? previousMonth(new Date()));
  const got = await fetchSources({ sources, window, get: httpGet(process.env.GH_TOKEN || process.env.GITHUB_TOKEN || "") });
  const { fresh, logged } = newItems(got.items, decisions);
  const out = opts.out ?? join(REDTEAM, "artifacts", "intake");
  await mkdir(out, { recursive: true });
  await writeFile(join(out, "title.txt"), `Red team intake ${window.month}\n`);
  await writeFile(join(out, "issue.md"), issueBody({ window, fresh, logged, failures: got.failures, total: got.total }));
  await writeFile(join(out, "new.json"), `${JSON.stringify(fresh, null, 2)}\n`);
  for (const f of got.failures) console.error(`intake: could not read ${f}`);
  console.log(`intake: ${window.month}: ${fresh.length} new, ${logged.length} already in the triage log; ${got.total - got.failures.length} of ${got.total} sources read`);
  if (got.total && got.failures.length === got.total) process.exit(1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main(process.argv.slice(2));
