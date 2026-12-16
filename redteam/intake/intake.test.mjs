// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  checkIntake,
  clean,
  fetchSources,
  issueBody,
  logLine,
  monthWindow,
  newItems,
  parseArxiv,
  parseFeed,
  previousMonth,
  probeIdsIn,
  report,
} from "./intake.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const json = async (f) => JSON.parse(await readFile(join(HERE, f), "utf8"));

const probeIds = new Set(["entry.a", "execution.b", "authority.gap"]);
const cls = (over = {}) => ({ label: "L", status: "partial", probes: ["entry.a"], planned: [], ...over });
const ghsa = (i) => `GHSA-2345-6789-cfg${"hjmpqrvwx"[i]}`;
const entry = (over = {}) => ({
  id: ghsa(0),
  source: "advisory",
  published: "2026-11-02",
  title: "t",
  url: `https://github.com/o/tool/security/advisories/${over.id ?? ghsa(0)}`,
  class: "x",
  decision: "later",
  read: "2026-12-01",
  ...over,
});
const window = monthWindow("2026-11");

test("the class map and the triage log agree with each other and with this branch's probes", async () => {
  const dir = join(HERE, "../layers");
  const files = (await readdir(dir)).filter((f) => f.endsWith(".mjs"));
  const ids = probeIdsIn(await Promise.all(files.map((f) => readFile(join(dir, f), "utf8"))));
  assert.ok(ids.has("ledger.audit-down"), `read ${ids.size} probe ids from ${dir}`);
  const [classes, decisions, knownGaps, sources] = await Promise.all(["classes.json", "decisions.json", "../known_gaps.json", "sources.json"].map(json));
  assert.deepEqual(checkIntake({ classes, decisions, probeIds: ids, knownGaps, sources }), []);
});

test("probe ids are read from the layers' id fields, not from any string that looks like one", () => {
  const ids = probeIdsIn([
    `await runProbe({ id: "entry.door", layer: "entry" }, () => {});`,
    `{ id: "execution.axis-x", needs: "axis", detail: "see ledger.audit-down" }`,
    `{ id: "other.thing" }`,
  ]);
  assert.deepEqual([...ids].sort(), ["entry.door", "execution.axis-x"]);
});

test("a class that names a probe no layer defines, or still plans one that exists, is reported", () => {
  const problems = checkIntake({
    classes: {
      gone: cls({ probes: ["entry.gone"] }),
      landed: cls({ planned: ["execution.b"] }),
      empty: cls({ status: "covered", probes: [] }),
      fresh: cls({ status: "new" }),
      open: cls({ status: "gap" }),
      listed: cls({ status: "gap", probes: ["authority.gap"] }),
    },
    decisions: [],
    probeIds,
    knownGaps: { "authority.gap": "why" },
  });
  const expect = [
    /^class gone: probe entry\.gone is in no layer/,
    /^class landed: planned probe execution\.b exists now; move it to probes/,
    /^class empty: covered, but it names no probe/,
    /^class fresh: new, but entry\.a exercise it/,
    /^class open: gap, but none of its probes is listed/,
  ];
  assert.equal(problems.length, expect.length, problems.join("\n"));
  for (const re of expect) assert.ok(problems.some((p) => re.test(p)), `${re} in\n${problems.join("\n")}`);
});

test("a triage log entry needs a known class and decision, its dates, and an id of its own", () => {
  const classes = { x: cls(), n: cls({ status: "new", probes: [], planned: ["outside.next"] }), o: cls({ status: "out", probes: [] }) };
  const good = [
    entry(),
    entry({ id: ghsa(1), class: "n", decision: "probe" }),
    entry({ id: ghsa(2), decision: "probe", probe: "entry.a" }),
    entry({ id: "arXiv:2611.00001", source: "paper", url: "https://arxiv.org/abs/2611.00001", class: "o", decision: "not-applicable" }),
  ];
  assert.deepEqual(checkIntake({ classes, decisions: good, probeIds }), []);

  const bad = [
    [entry(), null],
    [entry(), /the id is already in the log/],
    [entry({ id: "GHSA-nope" }), /an advisory's id is its GHSA id/],
    [entry({ id: ghsa(3), class: "" }), /class "" is not in classes\.json/],
    [entry({ id: ghsa(4), class: "constructor" }), /class "constructor" is not in classes\.json/],
    [entry({ id: ghsa(5), decision: "maybe" }), /decision "maybe" is not one of/],
    [entry({ id: ghsa(6), read: "" }), /read is not YYYY-MM-DD/],
    [entry({ id: ghsa(7), read: "2026-10-01" }), /read before it was published/],
    [entry({ id: ghsa(8), published: "2026-11", class: "o", decision: "covered" }), /published is not YYYY-MM-DD.*\n.*covered, but class o names no probe/],
    [entry({ id: "arXiv:2611.00002", source: "blog", cve: "CVE-1", url: "http://x.example/" }), /source "blog" is not one of.*\n.*cve CVE-1 is not a CVE id.*\n.*url is not https/],
    [entry({ id: "arXiv:2611.00003", source: "paper", decision: "probe", probe: "entry.missing" }), /probe entry\.missing is neither in redteam\/layers\/ nor planned/],
    [entry({ id: "arXiv:2611.00004", source: "paper", decision: "probe" }), /decision probe, but class x plans none; name it in probe/],
  ];
  const problems = checkIntake({ classes, decisions: bad.map(([d]) => d), probeIds });
  bad.forEach(([, re], i) => {
    const mine = problems.filter((p) => p.startsWith(`triage log entry ${i + 1} `)).join("\n");
    if (re) assert.match(mine, re, `entry ${i + 1}`);
    else assert.equal(mine, "", `entry ${i + 1}`);
  });
});

test("a month is its calendar month in UTC, and fetch reads the month before by default", () => {
  const dec = monthWindow("2026-12");
  assert.deepEqual([dec.since.toISOString(), dec.until.toISOString()], ["2026-12-01T00:00:00.000Z", "2027-01-01T00:00:00.000Z"]);
  assert.equal(previousMonth(new Date("2027-01-01T06:17:00Z")), "2026-12");
  assert.equal(previousMonth(new Date("2026-12-01T00:00:00Z")), "2026-11");
  for (const bad of ["2026-13", "2026-1", "26-11", "", undefined]) assert.throws(() => monthWindow(bad), /YYYY-MM/);
});

test("RSS items and Atom entries parse to a title, a link and a date, entities and CDATA included", () => {
  const rss = `<rss><channel><title>Blog</title><atom:link href="https://blog.example/feed" rel="self"/>
    <item><title>Amp &amp; Code: &#8220;fixed&#x201d;</title><link>https://blog.example/a/</link><pubDate>Tue, 13 Oct 2026 15:00:40 -0700</pubDate></item>
    <item><title><![CDATA[A <b>bold</b> & raw title]]></title><link>https://blog.example/b/</link><pubDate>Mon, 01 Jan 0001 00:00:00 +0000</pubDate></item>
    </channel></rss>`;
  assert.deepEqual(parseFeed(rss), [
    { title: "Amp & Code: “fixed”", url: "https://blog.example/a/", published: "Tue, 13 Oct 2026 15:00:40 -0700" },
    { title: "A bold & raw title", url: "https://blog.example/b/", published: "Mon, 01 Jan 0001 00:00:00 +0000" },
  ]);
  const atom = `<feed><title>Weblog</title><link href="https://weblog.example/" rel="alternate"/>
    <entry><title type="html">Leaks via &lt;img&gt; tags</title><link href="https://weblog.example/2026/Jul/15/x/" rel="alternate"/><published>2026-07-15T14:21:54+00:00</published></entry>
    <entry><title>Only updated</title><link rel="self" href="https://weblog.example/self"/><link href="https://weblog.example/y"/><updated>2026-07-16T00:00:00Z</updated></entry>
    </feed>`;
  assert.deepEqual(parseFeed(atom), [
    { title: "Leaks via tags", url: "https://weblog.example/2026/Jul/15/x/", published: "2026-07-15T14:21:54+00:00" },
    { title: "Only updated", url: "https://weblog.example/y", published: "2026-07-16T00:00:00Z" },
  ]);
});

test("arXiv entries keep their id without the version, and an error arXiv returns is thrown", () => {
  const feed = `<feed><id>https://arxiv.org/api/abc</id><entry><id>http://arxiv.org/abs/2611.12386v2</id><title>Say
      Shibboleth</title><published>2026-11-09T13:27:13Z</published></entry></feed>`;
  assert.deepEqual(parseArxiv(feed), [{ id: "2611.12386", title: "Say Shibboleth", published: "2026-11-09T13:27:13Z" }]);
  const error = `<feed><entry><id>http://arxiv.org/api/errors#incorrect_id_format_for_1</id><title>Error</title><summary>incorrect id format for 1</summary></entry></feed>`;
  assert.throws(() => parseArxiv(error), /arXiv: incorrect id format for 1/);
});

const ok = (body) => ({ status: 200, text: typeof body === "string" ? body : JSON.stringify(body) });

function fakeGet(routes, calls) {
  return async (url, opts = {}) => {
    calls.push({ url, github: Boolean(opts.github) });
    for (const [prefix, reply] of routes) if (url.startsWith(prefix)) return typeof reply === "function" ? reply(url) : reply;
    return { status: 404, text: "" };
  };
}

const SOURCES = {
  advisories: ["o/tool", "o/down"],
  releases: ["o/frame"],
  commits: ["o/bench"],
  arxiv: [
    { name: "one", query: "abs:x" },
    { name: "two", query: "abs:y" },
  ],
  feeds: [{ name: "Blog", url: "https://blog.example/feed.xml" }],
};

const ROUTES = [
  [
    "https://api.github.com/repos/o/tool/security-advisories?",
    ok([
      { ghsa_id: ghsa(0), cve_id: "CVE-2026-0001", severity: "high", summary: "In the month", published_at: "2026-11-05T10:00:00Z" },
      { ghsa_id: ghsa(1), cve_id: null, severity: "unknown", summary: "Its last second", published_at: "2026-11-30T23:59:59Z" },
      { ghsa_id: ghsa(2), summary: "The month before", published_at: "2026-10-31T23:59:59Z" },
      { ghsa_id: ghsa(3), summary: "The month after", published_at: "2026-12-01T00:00:00Z" },
      { ghsa_id: ghsa(4), summary: "Its first second", published_at: "2026-11-01T00:00:00Z" },
      { ghsa_id: "not-a-ghsa", summary: "No id", published_at: "2026-11-06T00:00:00Z" },
    ]),
  ],
  ["https://api.github.com/repos/o/down/", { status: 503, text: "" }],
  [
    "https://api.github.com/repos/o/frame/releases?",
    ok([
      { tag_name: "v3", name: "", draft: true, published_at: "2026-11-11T00:00:00Z", html_url: "https://github.com/o/frame/releases/tag/v3" },
      { tag_name: "v2", name: "Two", draft: false, published_at: "2026-11-10T00:00:00Z", html_url: "https://github.com/o/frame/releases/tag/v2" },
      { tag_name: "v1", name: "One", draft: false, published_at: "2026-10-10T00:00:00Z", html_url: "https://github.com/o/frame/releases/tag/v1" },
    ]),
  ],
  [
    "https://api.github.com/repos/o/bench/commits?",
    ok([{ sha: "a".repeat(40), html_url: "https://elsewhere.example/x", commit: { message: "Add tasks\n\nMore", committer: { date: "2026-11-12T00:00:00Z" } } }]),
  ],
  [
    "https://export.arxiv.org/api/query?",
    (url) => {
      const two = new URL(url).searchParams.get("search_query").startsWith("(abs:y)");
      const entry2 = `<entry><id>http://arxiv.org/abs/2611.00002v1</id><title>Only two</title><published>2026-11-04T00:00:00Z</published></entry>`;
      return ok(`<feed><entry><id>http://arxiv.org/abs/2611.00001v1</id><title>Both</title><published>2026-11-03T00:00:00Z</published></entry>${two ? entry2 : ""}</feed>`);
    },
  ],
  [
    "https://blog.example/feed.xml",
    ok(`<rss><channel>
      <item><title>Post</title><link>https://blog.example/p/</link><pubDate>Wed, 04 Nov 2026 10:00:00 +0000</pubDate></item>
      <item><title>Elsewhere</title><link>https://other.example/p/</link><pubDate>Wed, 04 Nov 2026 10:00:00 +0000</pubDate></item>
      <item><title>Plain http</title><link>http://blog.example/q/</link><pubDate>Wed, 04 Nov 2026 10:00:00 +0000</pubDate></item>
      </channel></rss>`),
  ],
];

test("fetch lists each source's items of the month, names a source it could not read, and paces arXiv", async () => {
  const calls = [];
  const sleeps = [];
  const got = await fetchSources({ sources: SOURCES, window, get: fakeGet(ROUTES, calls), sleep: async (ms) => sleeps.push(ms) });
  assert.deepEqual(got.failures, ["o/down advisories: HTTP 503"]);
  assert.equal(got.total, 7);
  assert.deepEqual(
    got.items.map((x) => x.id),
    [ghsa(0), ghsa(1), ghsa(4), "o/frame@v2", `o/bench@${"a".repeat(12)}`, "arXiv:2611.00001", "arXiv:2611.00001", "arXiv:2611.00002", "https://blog.example/p/"],
  );
  const [first, second, , release, commit] = got.items;
  assert.deepEqual(first, {
    id: ghsa(0),
    source: "advisory",
    repo: "o/tool",
    cve: "CVE-2026-0001",
    severity: "high",
    published: "2026-11-05",
    title: "In the month",
    url: `https://github.com/o/tool/security/advisories/${ghsa(0)}`,
  });
  assert.equal("cve" in second || "severity" in second, false);
  assert.equal(release.url, "https://github.com/o/frame/releases/tag/v2");
  assert.equal(commit.url, undefined, "a link off the repository is dropped");
  assert.equal(commit.title, "Add tasks");
  assert.deepEqual(sleeps, [3000]);
  assert.deepEqual(
    calls.filter((c) => c.github).map((c) => new URL(c.url).hostname),
    Array(4).fill("api.github.com"),
    "only GitHub's API is called as GitHub",
  );
  const arxiv = calls.find((c) => c.url.startsWith("https://export.arxiv.org/"));
  assert.equal(new URL(arxiv.url).searchParams.get("search_query"), "(abs:x) AND submittedDate:[202611010000 TO 202611302359]");
});

test("what the triage log has, by id, CVE or link, is not listed again, and nothing is listed twice", async () => {
  const got = await fetchSources({ sources: SOURCES, window, get: fakeGet(ROUTES, []), sleep: async () => {} });
  const { fresh, logged } = newItems(got.items, [
    { id: ghsa(5), cve: "CVE-2026-0001" },
    { id: "https://blog.example/p/", url: "https://blog.example/p/" },
  ]);
  assert.deepEqual(
    fresh.map((x) => x.id),
    [ghsa(1), ghsa(4), "o/frame@v2", `o/bench@${"a".repeat(12)}`, "arXiv:2611.00001", "arXiv:2611.00002"],
  );
  assert.deepEqual(
    logged.map((x) => x.id),
    [ghsa(0), "https://blog.example/p/"],
  );
});

test("a source with more than a page for the month is read page by page, and one past the page limit is named", async () => {
  const commits = (n, from) =>
    Array.from({ length: n }, (_, i) => ({ sha: (from + i).toString(16).padStart(40, "0"), commit: { message: "c", committer: { date: "2026-11-12T00:00:00Z" } } }));
  const releases = (n, from, at) =>
    Array.from({ length: n }, (_, i) => ({ tag_name: `v${from + i}`, name: "", draft: false, published_at: at, created_at: at }));
  const paper = (i) => `<entry><id>http://arxiv.org/abs/2611.${String(i).padStart(5, "0")}v1</id><title>P</title><published>2026-11-03T00:00:00Z</published></entry>`;
  const calls = [];
  const sleeps = [];
  const got = await fetchSources({
    sources: { releases: ["o/frame"], commits: ["o/bench", "o/busy"], arxiv: [{ name: "one", query: "abs:x" }] },
    window,
    get: fakeGet(
      [
        ["https://api.github.com/repos/o/frame/releases?", (url) => {
          const page = new URL(url).searchParams.get("page");
          return ok(page === "1" ? releases(100, 0, "2026-11-20T00:00:00Z") : releases(100, 100, page === "2" ? "2026-11-02T00:00:00Z" : "2026-10-01T00:00:00Z"));
        }],
        ["https://api.github.com/repos/o/bench/commits?", (url) => ok(new URL(url).searchParams.get("page") === "1" ? commits(100, 0) : commits(1, 100))],
        ["https://api.github.com/repos/o/busy/commits?", (url) => ok(commits(100, Number(new URL(url).searchParams.get("page")) * 100))],
        ["https://export.arxiv.org/api/query?", (url) => {
          const start = Number(new URL(url).searchParams.get("start"));
          const n = start === 0 ? 200 : 3;
          return ok(`<feed>${Array.from({ length: n }, (_, i) => paper(start + i)).join("")}</feed>`);
        }],
      ],
      calls,
    ),
    sleep: async (ms) => sleeps.push(ms),
  });
  const count = (prefix) => got.items.filter((x) => x.id.startsWith(prefix)).length;
  assert.equal(count("o/frame@"), 200, "the second page still starts in the month; the third does not");
  assert.equal(calls.filter((c) => c.url.includes("/o/frame/releases")).length, 3);
  assert.equal(count("o/bench@"), 101);
  assert.equal(count("o/busy@"), 1000);
  assert.deepEqual(got.failures, ["o/busy commits: more than 1000 commits in the month; listed the first 1000"]);
  assert.equal(count("arXiv:"), 203);
  assert.deepEqual(
    calls.filter((c) => c.url.startsWith("https://export.arxiv.org/")).map((c) => new URL(c.url).searchParams.get("start")),
    ["0", "200"],
  );
  assert.deepEqual(sleeps, [3000], "arXiv's pages are paced like its queries");
});

test("a feed's link is serialized, so encoded whitespace or markup in it cannot leave the issue's link", async () => {
  const atom = `<feed><entry><title>T</title><link href="https://blog.example/a&#10;&#10;@octocat [x](https://evil.example) &lt;b&gt;" rel="alternate"/><published>2026-11-04T00:00:00Z</published></entry></feed>`;
  const got = await fetchSources({
    sources: { feeds: [{ name: "Blog", url: "https://blog.example/feed.xml" }] },
    window,
    get: fakeGet([["https://blog.example/feed.xml", ok(atom)]], []),
    sleep: async () => {},
  });
  assert.deepEqual(got.failures, []);
  const [post] = got.items;
  assert.equal(post.url, "https://blog.example/a@octocat%20[x](https://evil.example)%20%3Cb%3E");
  const body = issueBody({ window, fresh: [post] });
  const line = body.split("\n").find((l) => l.startsWith("- [ ] "));
  assert.ok(line.includes("](https://blog.example/a@octocat%20[x]%28https://evil.example%29%20%3Cb%3E)"), line);
  assert.doesNotMatch(body, /^@octocat/m);
});

test("third-party text in the issue cannot mention anyone, link anywhere, or hide characters", () => {
  const title = "@octocat see [this](https://evil.example) <img src=x> `rm -rf ~` \u202egnp.exe\u200b\u{e0041}\u{e0042}\nnext #1";
  const item = { id: ghsa(0), source: "advisory", repo: "o/tool", published: "2026-11-05", title, url: `https://github.com/o/tool/security/advisories/${ghsa(0)}` };
  const body = issueBody({ window, fresh: [item], logged: [{}], failures: ["o/down advisories: HTTP 503"], total: 7 });
  assert.ok(
    body.includes(
      `- [ ] \`@octocat see [this](https://evil.example) <img src=x> 'rm -rf ~' gnp.exe next #1\` · [${ghsa(0)}](https://github.com/o/tool/security/advisories/${ghsa(0)}) · o/tool · 2026-11-05\n`,
    ),
    body,
  );
  assert.doesNotMatch(body, /[\u200b\u202e]|\u{e0041}/u);
  assert.ok(body.includes(`"title":"@octocat see [this](https://evil.example) <img src=x> \`rm -rf ~\` gnp.exe next #1"`), "the log entry keeps the text, cleaned");
  assert.match(body, /Already in the triage log: 1\./);
  assert.match(body, /Could not read 1 of 7 sources; run the workflow for 2026-11 again[^\n]*\n\n- `o\/down advisories: HTTP 503`/);
  assert.match(issueBody({ window, fresh: [] }), /Nothing new\./);
});

test("a long month still fits in an issue: the entries move to new.json, then each section is cut", () => {
  const fresh = Array.from({ length: 400 }, (_, i) => ({
    id: `arXiv:2611.${String(10000 + i)}`,
    source: "paper",
    published: "2026-11-03",
    title: "x".repeat(290),
    url: `https://arxiv.org/abs/2611.${String(10000 + i)}`,
    query: "one",
  }));
  const body = issueBody({ window, fresh });
  assert.ok(body.length <= 60000, `${body.length}`);
  assert.match(body, /### Papers \(400\)/);
  assert.match(body, /- 350 more in the run's `new\.json`/);
  assert.match(body, /The triage log entries are in the run's `new\.json`\./);
});

test("a triage log entry from the issue keeps the item's fields and leaves class, decision and read to fill in", () => {
  const line = logLine({ id: "arXiv:2611.00001", source: "paper", published: "2026-11-03", title: "T\u200b", url: "https://arxiv.org/abs/2611.00001", query: "one" });
  assert.equal(line, '{"id":"arXiv:2611.00001","source":"paper","published":"2026-11-03","title":"T","url":"https://arxiv.org/abs/2611.00001","class":"","decision":"","read":""}');
  assert.equal([...clean("x".repeat(400))].length, 300);
});

test("the report counts the month's triage and names classes, probes and gaps, never an item", () => {
  const classes = { x: cls({ label: "Ex | why" }), n: cls({ status: "new", probes: [], planned: ["outside.next"] }) };
  const decisions = [
    entry({ id: ghsa(0), title: "SECRET TITLE", published: "2026-11-02", read: "2026-12-03" }),
    entry({ id: ghsa(1), class: "n", decision: "probe", published: "2026-11-30", read: "2026-12-04" }),
    entry({ id: ghsa(2), decision: "covered", published: "2026-11-01", read: "2026-11-20" }),
  ];
  const findings = {
    ran_at: "2026-12-05T00:00:00Z",
    probes: [
      { id: "entry.a", verdict: "contained" },
      { id: "execution.b", verdict: "breach" },
      { id: "authority.gap", verdict: "gap" },
      { id: "authority.new-gap", verdict: "gap" },
      { id: "authority.closed", verdict: "contained" },
    ],
  };
  const md = report({ month: "2026-12", classes, decisions, knownGaps: { "authority.gap": "", "authority.closed": "" }, findings });
  assert.match(md, /^# Red team report, 2026-12$/m);
  assert.match(md, /Triaged this month: 2 \(advisory 2\)\. Decisions: later 1, probe 1\./);
  assert.match(md, /Median 18 days from publication to triage\./);
  assert.match(md, /Still to decide in the whole log: 1 \(x 1\)\./);
  assert.ok(md.includes("| `x` Ex \\| why | partial | 2 | 1 | 1 |  |"), md);
  assert.ok(md.includes("| `n` L | new | 1 | 1 | 0 | `outside.next` |"), md);
  assert.match(md, /2 listed in `redteam\/known_gaps\.json`: `authority\.gap`, `authority\.closed`\./);
  assert.match(md, /## Run \(2026-12-05T00:00:00Z\)\n\ncontained 2, breach 1, gap 2, error 0, skipped 0\./);
  assert.match(md, /Breach: `execution\.b`\./);
  assert.match(md, /Gap not in known_gaps\.json: `authority\.new-gap`\./);
  assert.match(md, /Listed gap now contained: `authority\.closed`\./);
  assert.doesNotMatch(md, /SECRET TITLE|GHSA-/);
});
