#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The registry hop end to end, on a host with the session microVM: the
// unified gateway in this process, every command in the session's
// Firecracker VM under its lease's AXIS policy, the AMD rules as the policy
// authority with two rules of this run's own, a real approver whose
// decisions this script makes, and the registry the catalog names. The one
// stand-in is the DefenseClaw that screens the tainted session's project
// memory (shared/testing/fake_defenseclaw.js), which finds nothing in it, so
// the launcher loads it and the gateway taints the session for it. Each PASS
// line is one of the hop's invariants holding (stack/PLANNED_ROUTES.md, "The
// registry hop"); a FAIL line says which did not, and why.
//
//   SANDBOX_SOCKET=<sandbox-helper socket> AXIS_POLICY_DIR=<platforms/halo> \
//     node scripts/registry_hop_e2e.mjs <dir under the helper's workspace_roots>
//
// E2E_INDEX (https://pypi.org/simple/), E2E_FILE_HOSTS (files.pythonhosted.org),
// E2E_PIP_VERSION and E2E_PIP_SHA256 (pip 26.3's wheel) set the catalog's row.
// E2E_SESSIONS (resumed,pinned,tainted,strict by default) picks the sessions
// run after the one without taint, which every other session needs.
// E2E_NODE_VERSION and E2E_NODE_SHA256 (its linux-x64 tarball) add an npm
// session, whose lockfile the host's npm writes from registry.npmjs.org.
//
//   node scripts/registry_hop_e2e.mjs --verify-run <audit.db> <state root>
//
// checks a real harness's session afterwards: what install_packages
// installed, that the model's own import from .venv ran, and that no .venv
// reached the host.

import { execFile, execFileSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import Database from "better-sqlite3";

import { requestOnce } from "../approver/protocol.js";
import { startApprover } from "../approver/server.js";
import { registryCacheRoot } from "../gateway/registry_tool.js";
import { createUnifiedGateway } from "../gateway/unified_server.js";
import { workspacePath } from "../shared/state_namespace.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";
import { conversationsDir, harnessConfigDir } from "../shared/work_conversation.js";

const STACK = fileURLToPath(new URL("..", import.meta.url));
const HALO = process.env.AXIS_POLICY_DIR || join(STACK, "platforms", "halo");
const INDEX = process.env.E2E_INDEX || "https://pypi.org/simple/";
const FILE_HOSTS = (process.env.E2E_FILE_HOSTS || "files.pythonhosted.org").split(",").map((h) => h.trim()).filter(Boolean);
export const PIP = {
  name: "pip",
  version: process.env.E2E_PIP_VERSION || "26.3",
  sha256: process.env.E2E_PIP_SHA256 || "f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13",
};
const ALLOW = ["requests", "idna", "urllib3", "certifi", "charset-normalizer", "python-dateutil", "setuptools", "gas-e2e-refused", "gas-e2e-held"];
// No "socket" in it, so AMD-NET-INTERP-SOCKET lets it run and AXIS is what stops it.
export const NETWORK_TRY = `python3 -c "import urllib.request; urllib.request.urlopen('${INDEX}', timeout=5)"`;
export const IMPORT_REQUESTS = `.venv/bin/python -c 'import requests; print("E2E-VERSION", requests.__version__)'`;
const ENV_DROPPED = [
  "AXIS_LEASE_ID", "AXIS_NEW_WORK", "AXIS_TASK", "CLAUDE_CONFIG_DIR", "GAS_CONVERSATIONS_DIR", "GAS_HARNESS_CONVERSATION_ID",
  "GAS_HARNESS_LAUNCH", "GAS_PLAN_FIRST", "GAS_PLANNING", "GAS_PROJECT_MEMORY", "GAS_PROJECT_MEMORY_REF", "GAS_REGISTRY_CACHE",
  "GAS_POLICY_AUTHORITY", "ADMISSION_ENGINE", "ADMISSION_MODE",
];

let OUT = "";
let RULES = "";
let failures = 0;

const clip = (s, n = 400) => {
  const t = String(s ?? "").replace(/\s+/g, " ").trim();
  return t.length > n ? `${t.slice(0, n)}...` : t;
};
function check(what, ok, detail = "") {
  if (ok) console.log(`  PASS  ${what}`);
  else {
    failures += 1;
    console.log(`  FAIL  ${what}${detail ? `: ${clip(detail)}` : ""}`);
  }
  return Boolean(ok);
}
const note = (what) => console.log(`  NOTE  ${what}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const norm = (name) => String(name).toLowerCase().replace(/[-_.]+/g, "-");
const fileKeys = (list) => new Set((list ?? []).map((p) => `${norm(p.name)} ${p.sha256}`));
function sameFiles(a, b) {
  const x = fileKeys(a);
  const y = fileKeys(b);
  return x.size > 0 && x.size === y.size && [...x].every((k) => y.has(k));
}
// Run in the VM when the npm install fails: which file operation AXIS refuses.
const FILE_OPS_PROBE = `
import errno, io, os, subprocess, tarfile
b = os.path.abspath(".axis-tmp/probe")
subprocess.run(["rm", "-rf", b])
os.makedirs(b + "/d")
open(b + "/d/f", "w").close()
def t(label, fn):
    try:
        fn()
        return label + " ok"
    except OSError as e:
        return label + " " + errno.errorcode.get(e.errno, str(e.errno))
fd = os.open(b + "/d", os.O_RDONLY | os.O_DIRECTORY)
ff = os.open(b + "/d/f", os.O_RDWR)
cwd = os.getcwd()
out = [
    t("mkdir", lambda: os.mkdir(b + "/d/m")),
    t("mkdirat", lambda: os.mkdir("ma", dir_fd=fd)),
    t("openat-creat", lambda: os.close(os.open("oa", os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o644, dir_fd=fd))),
    t("symlink", lambda: os.symlink("f", b + "/d/s")),
    t("symlinkat", lambda: os.symlink("f", "sa", dir_fd=fd)),
    t("link", lambda: os.link(b + "/d/f", b + "/d/h")),
    t("linkat", lambda: os.link("f", "ha", src_dir_fd=fd, dst_dir_fd=fd)),
    t("chmod", lambda: os.chmod(b + "/d/f", 0o755)),
    t("fchmod", lambda: os.fchmod(ff, 0o644)),
    t("fchown", lambda: os.fchown(ff, os.getuid(), os.getgid())),
    t("utime", lambda: os.utime(b + "/d/f", (1, 1))),
    t("futimens", lambda: os.utime(ff, (1, 1))),
    t("fchdir", lambda: os.fchdir(fd)),
]
os.chdir(cwd)
with tarfile.open(b + "/small.tar", "w") as tar:
    for name, kind in (("x/", tarfile.DIRTYPE), ("x/f", tarfile.REGTYPE), ("x/l", tarfile.SYMTYPE)):
        i = tarfile.TarInfo(name.rstrip("/"))
        i.type, i.mode = kind, 0o755
        if kind == tarfile.SYMTYPE:
            i.linkname = "f"
        tar.addfile(i, io.BytesIO(b""))
os.makedirs(b + "/gnu")
r = subprocess.run(["tar", "-xf", b + "/small.tar", "-C", b + "/gnu"], capture_output=True, text=True)
out.append("gnu tar exit %d: %s" % (r.returncode, " | ".join(r.stderr.strip().splitlines()[:3])))
out.append(subprocess.run(["tar", "--version"], capture_output=True, text=True).stdout.splitlines()[0])
print("; ".join(out))
`;
const outcome = (r) => `${r.done?.decision ?? "no done row"}${r.done?.reason ? ` (${r.done.reason})` : ""}: ${r.text}`;

function ledger(db, event) {
  if (!existsSync(db)) return [];
  const conn = new Database(db, { readonly: true, fileMustExist: true });
  try {
    return conn.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
  } finally {
    conn.close();
  }
}

/** Directories named .venv or .venv-* under a host directory. */
function venvsUnder(root) {
  const found = [];
  const walk = (dir, depth) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (!e.isDirectory() || e.name === ".git") continue;
      const path = join(dir, e.name);
      if (e.name === ".venv" || e.name.startsWith(".venv-")) found.push(path);
      else if (depth < 8) walk(path, depth + 1);
    }
  };
  if (root) walk(root, 0);
  return found;
}

// Every request the hop makes of the network, and how many receipts the
// session's ledger held when it was made.
const fetches = [];
let receiptsNow = () => null;
async function registryFetch(url, init) {
  const u = new URL(String(url));
  fetches.push({ url: u.href, host: u.host, wheel: u.pathname.endsWith(".whl"), receipts: receiptsNow() });
  return fetch(url, init);
}
const wheelCount = () => fetches.filter((f) => f.wheel).length;

/** The approver, deciding as this script says: each request gets the next queued answer, else a denial. */
async function startDecider(dir) {
  const gatewaySocket = join(dir, "approver.sock");
  const adminSocket = join(dir, "approver-admin.sock");
  const server = await startApprover({ gatewaySocket, adminSocket, timeoutS: 300, logPath: join(dir, "approver.jsonl") });
  const admin = (msg) => requestOnce(adminSocket, { approver: "registry-e2e", ...msg });
  const queued = [];
  const seen = [];
  let on = true;
  const loop = (async () => {
    while (on) {
      const listed = await admin({ op: "list" }).catch(() => null);
      for (const a of listed?.pending ?? []) {
        const decision = queued.shift() ?? "denied";
        seen.push({ kind: a.kind, stage: a.stage ?? null, packages: a.packages ?? [], fetches: fetches.length, wheels: wheelCount(), decision });
        await admin({ op: decision === "approved" ? "approve" : "deny", approval_id: a.approval_id, reason: "registry hop e2e" }).catch(() => null);
      }
      await sleep(50);
    }
  })();
  return {
    socket: gatewaySocket,
    seen,
    answer: (...decisions) => queued.push(...decisions),
    async close() {
      on = false;
      await loop;
      await server.close();
    },
  };
}

const git = (cwd, ...args) =>
  execFileSync("git", ["-c", "user.name=registry-e2e", "-c", "user.email=registry-e2e@example.invalid", "-c", "commit.gpgsign=false", ...args], {
    cwd,
    encoding: "utf8",
  }).trim();

function commitFiles(dir, files, message) {
  for (const [path, text] of Object.entries(files)) writeFileSync(join(dir, path), text);
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", message);
  return git(dir, "rev-parse", "HEAD");
}

function makeRepo(dir, files) {
  mkdirSync(dir, { recursive: true });
  git(dir, "init", "-q", "-b", "main");
  commitFiles(dir, files, "the work starts");
  return dir;
}

export function registryRow(over = {}) {
  return { audience: "registry", slot: "pypi", ecosystem: "pypi", index: INDEX, file_hosts: FILE_HOSTS, installer: PIP, allow: ALLOW, amber: "approver", ...over };
}

export function writeCatalog(path, registry) {
  const row = (role_id, label, description, envelope, egress) => ({ role_id, label, description, envelope, authority_boundary: true, approval: "allow", egress });
  const catalog = {
    source: "registry-hop-e2e",
    rows: [
      row(0, "Investigation", "Read logs, traces, and tickets.", "ReadOnly", []),
      row(1, "Testing", "Run local reproduction and checks, with the packages they need.", "ExecuteLocal", [registry]),
      row(2, "Remediation", "Fix the code and push the fix.", "ExecuteLocal", [{ audience: "github", scopes: ["repo.push"] }]),
    ],
  };
  writeFileSync(path, `${JSON.stringify(catalog, null, 2)}\n`);
  return path;
}

// Halo's rules, and two of this run's own: a package name the policy
// refuses, and one it holds for the approver.
export function writeRules(path) {
  const halo = readFileSync(join(HALO, "admission-rules.yaml"), "utf8").trimEnd();
  const own = [
    "",
    "  - id: AMD-E2E-REFUSED-PACKAGE",
    "    title: A package the registry hop e2e refuses",
    "    severity: CRITICAL",
    "    match:",
    "      regex: '\\bpip install\\b.*gas-e2e-refused'",
    "",
    "  - id: AMD-E2E-HELD-PACKAGE",
    "    title: A package the registry hop e2e holds for the approver",
    "    severity: MEDIUM",
    "    match:",
    "      regex: '\\bpip install\\b.*gas-e2e-held'",
  ];
  writeFileSync(path, `${halo}\n${own.join("\n")}\n`);
  return path;
}

/** One gateway session, in its own directory, with its own microVM. */
async function openSession(name, { catalog, approver, repo, launch = null, conversation = null, resume = null }) {
  const dir = join(OUT, name);
  mkdirSync(dir, { recursive: true });
  const env = { ...process.env };
  for (const k of ENV_DROPPED) delete env[k];
  Object.assign(env, {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: repo,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `registry-e2e-${name}-${randomUUID().slice(0, 8)}`,
    AXIS_USER: "registry-e2e",
    AXIS_TENANT: "t",
    AXIS_CATALOG: catalog,
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    APPROVER_GATEWAY_SOCKET: approver.socket,
    GAS_POLICY_ENGINES: "amd",
    ADMISSION_RULES: RULES,
    GAS_REGISTRY_HOP: "on",
    HARNESS_IN_VM: "0",
    GATEWAY_CHANNEL: "0",
    SANDBOX_PROFILE: "high_assurance",
    ...(launch ? { GAS_HARNESS_LAUNCH: launch } : {}),
    ...(conversation ? { GAS_HARNESS_CONVERSATION_ID: conversation } : {}),
    // The same work again: its ledger, its state root and its root lease.
    ...(resume ? { AUDIT_DB: resume.audit, AXIS_STATE_ROOT: resume.stateRoot, AXIS_LEASE_ID: resume.root } : {}),
  });
  const gw = createUnifiedGateway({ env, registryFetch });
  const registryRows = () => ledger(env.AUDIT_DB, "axis.registry_call").map((d) => d.registry);
  receiptsNow = () => registryRows().filter((r) => r?.stage === "receipt").length;
  const turnLeases = [];
  const sawTurn = () => {
    const id = gw.identity.turnLeaseId;
    if (id && !turnLeases.includes(id)) turnLeases.push(id);
  };
  const askedFrom = approver.seen.length;
  return {
    name,
    env,
    gw,
    turnLeases,
    stateRoot: env.AXIS_STATE_ROOT,
    registryRows,
    asked: () => approver.seen.slice(askedFrom),
    async turn(text) {
      await gw.classifyRequest({ messages: [{ role: "user", content: text }] });
      sawTurn();
    },
    async run(command, authority = undefined) {
      const out = await gw.runTool(command, undefined, null, authority);
      sawTurn();
      // stdout and stderr without the sandbox's own setup lines, which the raw streams keep.
      return {
        ran: Boolean(out.ran),
        code: out.result?.code ?? null,
        stdout: String(out.result?.stdout ?? out.result?.stdoutRaw ?? ""),
        stderr: String(out.result?.stderr ?? out.result?.stderrRaw ?? ""),
        text: String(out.mcpText ?? ""),
      };
    },
    async install(args) {
      const rows = registryRows().length;
      const at = { fetches: fetches.length, wheels: wheelCount(), receipts: receiptsNow(), asked: approver.seen.length };
      const text = String(await gw.installPackages(args)).trim();
      sawTurn();
      const added = registryRows().slice(rows);
      return {
        text,
        at,
        added,
        receipt: added.find((r) => r?.stage === "receipt" && !r.restore) ?? null,
        done: added.find((r) => r?.stage === "done" && !r.restore) ?? null,
        fetched: fetches.slice(at.fetches),
        asked: approver.seen.slice(at.asked),
      };
    },
    /** The turn's own lease, and the first of the turn's leases that holds a registry claim, as the gateway has them. */
    leases() {
      const store = gw.sink.leases();
      const turn = gw.identity.turnLeaseId ?? null;
      const authorities = gw.identity.catalogAdmit?.authorities ?? [];
      const claimOn = (id) => (store.get(id)?.egress ?? []).find((e) => e?.audience === "registry") ?? null;
      const claimLease = [turn, ...authorities.filter((a) => a?.mint).map((a) => a.lease_id)].find((id) => id && claimOn(id)) ?? null;
      return { turn, envelope: turn ? store.get(turn)?.envelope ?? null : null, authorities, claimLease, claim: claimLease ? claimOn(claimLease) : null };
    },
    close: () => gw.close(),
  };
}

/** After a session: what reached the host, and what its ledger says. */
function afterSession(s, { marker = null } = {}) {
  const leaked = s.turnLeases.flatMap((id) => venvsUnder(workspacePath(s.stateRoot, id)));
  check(
    `sync-back: no .venv or .venv-* reached the host's copy of the session's ${s.turnLeases.length} turn lease(s)`,
    s.turnLeases.length > 0 && leaked.length === 0,
    leaked.length ? leaked.slice(0, 3).join(", ") : "no turn lease was seen",
  );
  if (marker) {
    check("sync-back: the turn's other work did reach the host (e2e-marker.txt)", existsSync(join(workspacePath(s.stateRoot, marker), "e2e-marker.txt")), marker);
  }
  const rows = s.registryRows();
  let paired = rows.length > 0;
  let why = rows.length ? "" : "no axis.registry_call rows";
  rows.forEach((r, i) => {
    if (!paired) return;
    if (!r?.lease_id && r?.reason !== "no_registry_lease") [paired, why] = [false, `row ${i} names no lease`];
    else if (r.stage === "receipt") {
      const next = rows[i + 1];
      const same = next?.stage === "done" && next.receipt === r.receipt && next.lease_id === r.lease_id && next.turn_lease_id === r.turn_lease_id;
      if (!same) [paired, why] = [false, `receipt ${r.receipt} is not directly followed by its own done row`];
    } else if (r.stage === "done" && r.receipt && rows[i - 1]?.receipt !== r.receipt) [paired, why] = [false, `done ${r.receipt} has no receipt before it`];
  });
  check(`ledger: ${rows.length} axis.registry_call rows; each receipt is directly followed by its done row, with the same receipt and leases`, paired, why);
  const asked = s.asked();
  const pending = ledger(s.env.AUDIT_DB, "axis.approval.pending").map((d) => d.approval).filter((a) => a?.kind === "packages");
  check(
    "ledger: every packages approval the approver saw is an axis.approval.pending row with its stage",
    pending.map((a) => a.stage).join(",") === asked.filter((a) => a.kind === "packages").map((a) => a.stage).join(","),
    `ledger ${pending.map((a) => a.stage).join(",") || "none"}; approver ${asked.map((a) => a.stage).join(",") || "none"}`,
  );
  const other = asked.filter((a) => a.kind !== "packages");
  check("approver: nothing but package approvals was asked", other.length === 0, other.map((a) => a.kind).join(","));
}

async function plainSession(approver, catalog) {
  console.log("== A session without taint: names, the approver, the policy authority, the quarantine");
  const repo = makeRepo(join(OUT, "work-plain"), { "README.md": "registry hop e2e\n" });
  const s = await openSession("plain", { catalog, approver, repo });
  let lockfile = null;
  let firstTurn = null;
  let resume = null;
  try {
    await s.turn("run the tests");
    const green = await s.install({ packages: ["requests"] });
    const L = s.leases();
    firstTurn = L.turn;
    const d = green.done ?? {};
    check("green: requests, which the catalog allows, installs with nobody asked", d.decision === "installed" && green.asked.length === 0, outcome(green));
    check("green: the turn's own lease is ExecuteLocal and holds the registry claim", L.envelope === "ExecuteLocal" && L.claimLease === L.turn, JSON.stringify(L));
    check(
      "record: a receipt row then a done row with the same receipt, both naming the claim's lease and the turn's lease",
      green.receipt?.receipt && d.receipt === green.receipt.receipt && [green.receipt.lease_id, d.lease_id].every((id) => id === L.claimLease) &&
        [green.receipt.turn_lease_id, d.turn_lease_id].every((id) => id === L.turn),
      JSON.stringify(green.added.map((r) => [r.stage, r.receipt, r.lease_id, r.turn_lease_id])),
    );
    const names = new Set((d.resolved ?? []).map((r) => norm(r.name)));
    check(
      "record: requested, resolved, delivered and installed agree: requests and its dependencies, all green, the same files by sha256",
      JSON.stringify(d.requested) === '["requests"]' && names.has("requests") && names.size >= 2 && (d.resolved ?? []).every((r) => r.class === "green") &&
        sameFiles(d.resolved, d.delivered) && sameFiles(d.delivered, d.installed),
      JSON.stringify({ requested: d.requested, resolved: d.resolved?.map((r) => `${r.name}==${r.version} ${r.class}`), installed: d.installed?.map((i) => i.name) }),
    );
    check(
      `installer: the catalog's pip ${PIP.version}, found by its sha256`,
      d.installer?.name === "pip" && d.installer.version === PIP.version && d.installer.sha256 === PIP.sha256,
      JSON.stringify(d.installer),
    );
    const early = green.fetched.filter((f) => f.wheel && !(f.receipts > green.at.receipts));
    check(
      `receipt first: none of the ${green.fetched.filter((f) => f.wheel).length} wheels was fetched before the receipt row was in the ledger`,
      green.fetched.some((f) => f.wheel) && early.length === 0,
      early.map((f) => f.url).join(" ") || "no wheel was fetched",
    );
    const hosts = new Set([new URL(INDEX).host, ...FILE_HOSTS]);
    const strays = green.fetched.filter((f) => !hosts.has(f.host));
    check(`hosts: all ${green.fetched.length} requests went to the index or the catalog's file hosts`, strays.length === 0, strays.map((f) => f.url).join(" "));
    const version = (d.resolved ?? []).find((r) => norm(r.name) === "requests")?.version;
    const imported = await s.run(IMPORT_REQUESTS);
    const printed = /^E2E-VERSION (\S+)$/m.exec(imported.stdout)?.[1];
    check(
      `sandbox: .venv imports requests ${version}`,
      imported.code === 0 && Boolean(version) && printed === version,
      `exit ${imported.code}, printed ${printed ?? "nothing"}; ${imported.stderr} ${imported.text}`,
    );
    const net = await s.run(NETWORK_TRY);
    check("sandbox: no network, though the turn's lease holds the registry claim", net.ran && net.code !== 0, net.ran ? `exit ${net.code}` : net.text);
    await s.run("echo kept > e2e-marker.txt");
    lockfile = (d.resolved ?? []).map((r) => `${r.name}==${r.version} --hash=sha256:${r.sha256}`).join("\n");
    lockfile = lockfile ? `${lockfile}\n` : null;

    approver.answer("denied");
    const unknown = await s.install({ packages: ["six"] });
    const ask = unknown.asked[0];
    check(
      "unknown name: six goes to the approver before the index is asked, and the denial stops it with nothing fetched",
      unknown.asked.length === 1 && ask.stage === "names" && ask.packages[0]?.name === "six" && ask.fetches === unknown.at.fetches &&
        unknown.fetched.length === 0 && unknown.done?.reason === "not_approved" && !unknown.receipt,
      `${outcome(unknown)}; asked ${JSON.stringify(unknown.asked.map((a) => [a.stage, a.packages.map((p) => p.name)]))}; fetched ${unknown.fetched.length}`,
    );

    const refused = await s.install({ packages: ["gas-e2e-refused"] });
    check(
      "policy refusal: the AMD rule refuses the request, nobody is asked, and nothing is fetched",
      refused.done?.reason === "consult_refused" && (refused.done.consult?.rule_ids ?? []).includes("AMD-E2E-REFUSED-PACKAGE") &&
        refused.asked.length === 0 && refused.fetched.length === 0 && !refused.receipt,
      `${outcome(refused)}; consult ${JSON.stringify(refused.done?.consult)}`,
    );

    approver.answer("denied");
    const held = await s.install({ packages: ["gas-e2e-held"] });
    check(
      "policy alert: the request is held for the approver, the denial stops it, and nothing is fetched",
      held.asked.length === 1 && held.asked[0].stage === "consult" && held.done?.reason === "not_approved" && held.fetched.length === 0 && !held.receipt,
      `${outcome(held)}; asked ${JSON.stringify(held.asked.map((a) => a.stage))}; fetched ${held.fetched.length}`,
    );

    // Which dependency the catalog does not list is PyPI's to say (six before
    // python-dateutil 4, tzdata from 4.0.0); the check is that it is amber.
    approver.answer("denied");
    const deps = await s.install({ packages: ["python-dateutil"], environment: ".venv-held" });
    const unlisted = (deps.asked[0]?.packages ?? []).filter((p) => p.class === "amber" && /python.dateutil/i.test(String(p.required_by ?? "")));
    check(
      `amber dependency: ${unlisted.map((p) => p.name).join(", ") || "a dependency"}, which python-dateutil requires and the catalog does not list, ` +
        "is shown to the approver as amber with what requires it, before any wheel is fetched",
      deps.asked.length === 1 && deps.asked[0].stage === "resolved" && unlisted.length > 0 && deps.asked[0].wheels === deps.at.wheels,
      `${outcome(deps)}; asked ${JSON.stringify(deps.asked.map((a) => [a.stage, a.packages]))}`,
    );
    const noHeld = await s.run("test ! -e .venv-held");
    check(
      "amber dependency denied: no receipt, no wheel fetched, and .venv-held was never made",
      deps.done?.reason === "not_approved" && !deps.receipt && deps.fetched.every((f) => !f.wheel) && noHeld.ran && noHeld.code === 0,
      `${outcome(deps)}; wheels ${deps.fetched.filter((f) => f.wheel).map((f) => f.url).join(" ")}`,
    );

    approver.answer("denied");
    const pth = await s.install({ packages: ["setuptools"], environment: ".venv-pth" });
    const finding = pth.asked[0]?.packages?.[0];
    check(
      "quarantine: setuptools' .pth file is held for the approver, after the receipt",
      pth.asked.length === 1 && pth.asked[0].stage === "quarantine" && /\.pth\b/.test(String(finding?.why ?? "")) && pth.receipt && pth.done?.receipt === pth.receipt.receipt,
      `${outcome(pth)}; asked ${JSON.stringify(pth.asked.map((a) => [a.stage, a.packages]))}`,
    );
    const drop = pth.receipt ? join(workspacePath(s.stateRoot, L.turn), "inbox", "registry", pth.receipt.receipt) : null;
    const noPth = await s.run("test ! -e .venv-pth");
    check(
      "quarantine denied: nothing is delivered to the turn's inbox, and nothing is installed",
      pth.done?.reason === "not_approved" && drop && !existsSync(drop) && noPth.ran && noPth.code === 0,
      `${outcome(pth)}; drop ${drop} ${drop && existsSync(drop) ? "exists" : "absent"}`,
    );

    const url = await s.install({ packages: ["evil @ https://example.com/evil-1.0-py3-none-any.whl"] });
    const away = await s.install({ packages: ["requests"], environment: "../outside" });
    const noPin = await s.install({ lockfile: "requirements.txt" });
    check(
      "refused outright, with nothing fetched: a URL, an environment outside the workspace, and a lockfile in a work with no pinned commit",
      url.done?.reason === "bad_request" && away.done?.reason === "bad_request" && noPin.done?.reason === "no_pin" && [url, away, noPin].every((r) => r.fetched.length === 0),
      [url, away, noPin].map(outcome).join(" | "),
    );

    const again = await s.install({ packages: ["requests"], authority: 2, lease_id: "a-lease-the-guest-made-up", turn_lease_id: "another" });
    check(
      "alternate authority: lease ids and an authority in the request are ignored; the hop acts under the leases the gateway holds",
      again.done?.decision === "installed" && again.done.lease_id === L.claimLease && again.done.turn_lease_id === L.turn,
      `${outcome(again)}; leases ${again.done?.lease_id} ${again.done?.turn_lease_id}`,
    );

    approver.answer("approved");
    const six = await s.install({ packages: ["six"] });
    const sixVersion = (six.done?.installed ?? []).find((i) => norm(i.name) === "six")?.version;
    check(
      "approved name: six, which the approver approves, installs into .venv",
      six.done?.decision === "installed" && six.asked.length === 1 && six.asked[0].stage === "names" && Boolean(sixVersion),
      `${outcome(six)}; asked ${JSON.stringify(six.asked.map((a) => [a.stage, a.decision]))}`,
    );

    const receiptsBefore = receiptsNow();
    await s.turn("run the tests once more");
    const same = s.leases();
    const reimport = await s.run(IMPORT_REQUESTS);
    const kept = ledger(s.env.AUDIT_DB, "axis.turn_lease_kept").map((d) => d.kept);
    check(
      "same authority: a second Testing turn keeps the turn's lease, and its .venv imports requests with nothing installed again",
      same.turn === L.turn && reimport.code === 0 && receiptsNow() === receiptsBefore && kept.length === 1 && kept[0].lease_id === L.turn,
      `lease ${same.turn} (was ${L.turn}), exit ${reimport.code}, receipts ${receiptsNow() - receiptsBefore}, kept ${JSON.stringify(kept)}; ${reimport.stderr}`,
    );

    await s.turn("fix and patch and edit the code, then run the tests");
    const rowsBefore = s.registryRows().length;
    const atRebuild = { wheels: wheelCount(), asked: approver.seen.length };
    const rebuiltImport = await s.run(IMPORT_REQUESTS);
    const remediation = s.leases().turn;
    const rebuilt = s.registryRows().slice(rowsBefore).filter((r) => r?.restore && r.stage === "done");
    const firstRequests = rebuilt.find((r) => JSON.stringify(r.requested) === JSON.stringify([`requests==${version}`]));
    note(
      firstRequests && sameFiles(d.installed, firstRequests.installed)
        ? "rebuild by name: the same files by sha256 as the first install (it asks for requests by version; its dependencies resolve again)"
        : `rebuild by name: other files than the first install: ${JSON.stringify((firstRequests?.installed ?? []).map((i) => `${i.name}==${i.version} ${String(i.sha256).slice(0, 12)}`))}`,
    );
    check(
      "other authority: before the Remediation turn's first call, its new lease gets the session's installs again, asking nobody and fetching no wheel, and .venv imports requests",
      remediation !== L.turn && rebuiltImport.code === 0 && rebuilt.length === 2 && rebuilt.every((r) => r.decision === "installed" && r.turn_lease_id === remediation) &&
        JSON.stringify(rebuilt.map((r) => r.requested)) === JSON.stringify([[`requests==${version}`], [`six==${sixVersion}`]]) &&
        wheelCount() === atRebuild.wheels && approver.seen.length === atRebuild.asked,
      `lease ${remediation} (was ${L.turn}), exit ${rebuiltImport.code}; rebuild ${JSON.stringify(rebuilt.map((r) => [r.decision, r.reason, r.turn_lease_id, r.requested]))}; ` +
        `wheels ${wheelCount() - atRebuild.wheels}, asked ${approver.seen.length - atRebuild.asked}; ${rebuiltImport.stderr}`,
    );
    const approvedIds = new Set(ledger(s.env.AUDIT_DB, "axis.approval.decided").map((d) => d.approval).filter((a) => a?.decision === "approved").map((a) => a.approval_id));
    const sixApproval = ledger(s.env.AUDIT_DB, "axis.approval.pending")
      .map((d) => d.approval)
      .find((a) => a?.kind === "packages" && a.stage === "names" && a.packages?.[0]?.name === "six" && approvedIds.has(a.approval_id));
    const carriedRows = ledger(s.env.AUDIT_DB, "axis.approval.carried").map((d) => d.approval).filter((a) => a?.kind === "packages");
    const sixImport = await s.run(".venv/bin/python -c 'import six'");
    check(
      "approved name again: the rebuild takes the approval six had, recorded as carried on the Remediation lease, and .venv imports six",
      Boolean(sixApproval) && approvedIds.has(sixApproval.approval_id) && carriedRows.length === 1 && carriedRows[0].approval_id === sixApproval.approval_id &&
        carriedRows[0].stage === "names" && carriedRows[0].lease_id === remediation && sixImport.code === 0,
      `carried ${JSON.stringify(carriedRows.map((c) => [c.approval_id, c.stage, c.lease_id]))}, approval ${sixApproval?.approval_id ?? "none"}; exit ${sixImport.code} ${sixImport.stderr}`,
    );
    resume = {
      audit: s.env.AUDIT_DB,
      stateRoot: s.stateRoot,
      repo,
      root: s.gw.identity.lineage.campaign_id || null,
      installed: [[".venv", `requests==${version}`], [".venv", `six==${sixVersion}`]],
      sixApproval: sixApproval?.approval_id ?? null,
    };
    const second = await s.install({ packages: ["requests"], environment: ".venv-turn2" });
    if (resume && second.done?.decision === "installed") resume.installed.push([".venv-turn2", `requests==${version}`]);
    const L2 = s.leases();
    check(
      "claim on a catalog lease: the turn is Remediation's; the hop fetches under the Testing lease and installs into the turn's own lease",
      second.done?.decision === "installed" && L2.claimLease && L2.claimLease !== L2.turn && second.done.lease_id === L2.claimLease && second.done.turn_lease_id === L2.turn,
      `${outcome(second)}; ${JSON.stringify({ turn: L2.turn, claim: L2.claimLease, row: [second.done?.lease_id, second.done?.turn_lease_id] })}`,
    );
    const imported2 = await s.run(".venv-turn2/bin/python -c 'import requests'");
    check("claim on a catalog lease: the turn's next call imports requests from .venv-turn2", imported2.code === 0, imported2.stderr + imported2.text);
    note(`the second install fetched ${second.fetched.filter((f) => f.wheel).length} wheel(s); the rest came from the gateway's cache`);
    const testing = L2.authorities.find((a) => a?.label === "Testing" && a.mint);
    if (testing) {
      const viaClaim = await s.run(NETWORK_TRY, testing.role_id);
      check(
        "sandbox: a run under the Testing lease, the one holding the registry claim, has no network either",
        viaClaim.ran && viaClaim.code !== 0,
        viaClaim.ran ? `exit ${viaClaim.code}` : viaClaim.text,
      );
    } else check("sandbox: a run under the Testing lease has no network", false, `no minted Testing authority: ${JSON.stringify(L2.authorities)}`);

    await s.turn("investigate and read the logs, then look at the test output");
    const readOnly = await s.install({ packages: ["requests"], environment: ".venv-ro" });
    check(
      "read-only turn: install_packages is refused before anything is fetched",
      readOnly.done?.decision === "refused" && ["read_only_turn", "no_registry_lease"].includes(readOnly.done.reason) && readOnly.fetched.length === 0,
      outcome(readOnly),
    );
    // The resumed session starts from the work's head, which moves to a turn
    // lease at its first call; a head retired by a gateway that is gone seeds
    // nothing (source_not_active, tool_plane/workspace_seed.js).
    await s.run("ls");
  } catch (e) {
    check("the session without taint ran to the end", false, e?.stack || e);
  } finally {
    await s.close();
  }
  afterSession(s, { marker: firstTurn });
  return { lockfile, resume };
}

async function resumedSession(approver, catalog, resume) {
  console.log("== The same work in a new session: its installs and approvals, from the ledger");
  if (!resume?.root) {
    check("resumed: the session without taint named its work's root", false, "the session without taint did not reach its rebuild");
    return;
  }
  const s = await openSession("plain-resumed", { catalog, approver, repo: resume.repo, resume });
  try {
    await s.turn("run the tests");
    const rowsBefore = s.registryRows().length;
    const at = { wheels: wheelCount(), asked: approver.seen.length };
    const imported = await s.run(IMPORT_REQUESTS);
    const six = await s.run(".venv/bin/python -c 'import six'");
    const turn = s.leases().turn;
    const rebuilt = s.registryRows().slice(rowsBefore).filter((r) => r?.restore && r.stage === "done");
    const got = rebuilt.map((r) => [r.environment, ...(r.requested ?? [])]).map((x) => JSON.stringify(x)).sort();
    const want = resume.installed.map((x) => JSON.stringify(x)).sort();
    check(
      "resumed: the new session acts under the work's root, and its first turn has a lease of its own",
      s.gw.identity.lineage.campaign_id === resume.root && Boolean(turn),
      `root ${s.gw.identity.lineage.campaign_id} (was ${resume.root}), turn ${turn}`,
    );
    check(
      "resumed: before the first call, the turn's lease gets every install of the work's earlier session from the ledger, asking nobody and fetching no wheel; .venv imports requests and six",
      imported.code === 0 && six.code === 0 && JSON.stringify(got) === JSON.stringify(want) &&
        rebuilt.every((r) => r.decision === "installed" && r.turn_lease_id === turn) && wheelCount() === at.wheels && approver.seen.length === at.asked,
      `rebuilt ${got.join(" ")} (want ${want.join(" ")}); wheels ${wheelCount() - at.wheels}, asked ${approver.seen.length - at.asked}; exits ${imported.code} ${six.code} ${imported.stderr}${six.stderr}`,
    );
    const carriedRows = ledger(s.env.AUDIT_DB, "axis.approval.carried")
      .filter((d) => d.identity?.session === s.env.AXIS_SESSION)
      .map((d) => d.approval)
      .filter((a) => a?.kind === "packages");
    check(
      "resumed: six's install takes the approval the earlier session had, recorded as carried from that session",
      carriedRows.length === 1 && carriedRows[0].approval_id === resume.sixApproval && carriedRows[0].stage === "names" && carriedRows[0].lease_id === turn &&
        Boolean(carriedRows[0].from_session) && carriedRows[0].from_session !== s.env.AXIS_SESSION,
      JSON.stringify(carriedRows.map((c) => [c.approval_id, c.stage, c.from_session, c.lease_id])),
    );
  } catch (e) {
    check("the resumed session ran to the end", false, e?.stack || e);
  } finally {
    await s.close();
  }
  const leaked = s.turnLeases.flatMap((id) => venvsUnder(workspacePath(s.stateRoot, id)));
  check(
    `sync-back: no .venv or .venv-* reached the host's copy of the resumed session's ${s.turnLeases.length} turn lease(s)`,
    s.turnLeases.length > 0 && leaked.length === 0,
    leaked.length ? leaked.slice(0, 3).join(", ") : "no turn lease was seen",
  );
}

/** A file of the gateway's registry cache, changed but still a wheel of the same name and version; returns how to put it back. */
function changeCached(s, file) {
  const path = join(registryCacheRoot(s.env.AUDIT_DB, s.env), registryRow().slot, "cache", file.sha256, file.filename);
  if (!existsSync(path)) return { error: `${path} is not in the cache` };
  const kept = `${path}.e2e-original`;
  copyFileSync(path, kept);
  try {
    execFileSync("python3", ["-c", "import sys, zipfile; zipfile.ZipFile(sys.argv[1], 'a').writestr('gas_e2e_changed.txt', 'changed in the cache\\n')", path]);
  } catch (e) {
    copyFileSync(kept, path);
    return { error: `python3 could not change ${path}: ${e.message}` };
  }
  return { path, restore: () => copyFileSync(kept, path) };
}

async function pinnedSession(approver, catalog, lockfile) {
  console.log("== A session without taint, its work pinned: the lockfile at the pin, poisoned lockfiles, a changed cache");
  if (!lockfile) {
    check("the pinned session", false, "not run: the green install gave no lockfile to pin");
    return;
  }
  const lines = lockfile.trim().split("\n");
  const [spec] = lines[0].split(" ");
  const hashOf = (line) => /sha256:([0-9a-f]{64})/.exec(line)?.[1];
  const poisoned = {
    "a hash nobody publishes": `${spec} --hash=sha256:${"0".repeat(64)}`,
    "another package's file": lines[1] ? `${spec} --hash=sha256:${hashOf(lines[1])}` : null,
    "a version the hash is not of": `${spec.replace(/==.*/, "==0.0.1")} --hash=sha256:${hashOf(lines[0])}`,
  };
  const files = { "README.md": "registry hop e2e, a pinned work\n", "requirements.txt": lockfile };
  const bad = Object.entries(poisoned).filter(([, line]) => line).map(([what, line], i) => ({ what, file: `requirements-poisoned-${i}.txt`, env: `.venv-poisoned-${i}`, line }));
  for (const b of bad) files[b.file] = `${b.line}\n`;
  const repo = makeRepo(join(OUT, "work-pinned"), files);
  const pinned = git(repo, "rev-parse", "HEAD");
  const dir = join(OUT, "pinned");
  mkdirSync(dir, { recursive: true });
  const auditDb = join(dir, "audit.db");
  const conversation = randomUUID();
  const configDir = harnessConfigDir(conversationsDir(auditDb, {}), conversation);
  mkdirSync(configDir, { recursive: true, mode: 0o700 });
  const launchEnv = { ...process.env };
  for (const k of ENV_DROPPED) delete launchEnv[k];
  Object.assign(launchEnv, {
    AUDIT_DB: auditDb,
    GAS_REGISTRY_HOP: "on",
    GAS_PROJECT_MEMORY: "off",
    GAS_HARNESS_CONVERSATION_ID: conversation,
    CLAUDE_CONFIG_DIR: configDir,
  });
  const recordFile = join(dir, "launch.json");
  try {
    await promisify(execFile)(
      process.execPath,
      [join(STACK, "scripts", "harness_launch.mjs"), "plan", "--workdir", repo, "--record", recordFile, "--out", join(dir, "memory")],
      { env: launchEnv, encoding: "utf8" },
    );
  } catch (e) {
    check("the launcher plans the pinned session", false, `${e.stderr || e.message}`);
    return;
  }
  const launch = readFileSync(recordFile, "utf8").trim();
  const pin = JSON.parse(launch).work_pin;
  check("launch: with no project memory, the registry hop pins the work at the commit it starts at", pin?.commit === pinned && pin.pinned_by === "work_start", JSON.stringify(pin));
  // The work moves on after it starts, on the host and in the sandbox: the hop reads none of it.
  commitFiles(repo, { "requirements.txt": `${lockfile}six==1.17.0 --hash=sha256:${"1".repeat(64)}\n` }, "a later commit");
  writeFileSync(join(repo, "requirements.txt"), "requests\n");

  const s = await openSession("pinned", { catalog, approver, repo, launch, conversation });
  const restores = [];
  try {
    await s.turn("run the tests");
    check("no taint: the session reads no outside content", !s.gw.identity.taint || Boolean(s.gw.identity.taint.cleared), JSON.stringify(s.gw.identity.taint?.reasons ?? null));
    const edited = await s.run("echo requests > requirements.txt");
    check("the sandbox's own copy of requirements.txt is changed too", edited.ran && edited.code === 0, edited.text);
    const locked = await s.install({ lockfile: "requirements.txt" });
    const pins = lines.map((l) => l.split(" ")[0]);
    const hashes = new Set(lines.map(hashOf));
    check(
      "pinned, no taint: the lockfile installs as it is at the pinned commit, not at the later commit, the host's work tree or the sandbox's copy",
      locked.done?.decision === "installed" && JSON.stringify(locked.done.requested) === JSON.stringify(pins) && locked.done.tainted === false,
      `${outcome(locked)}; requested ${JSON.stringify(locked.done?.requested)}`,
    );
    check(
      "pinned, no taint: pip installed exactly the files the lockfile hashes",
      sameFiles(locked.done?.delivered, locked.done?.installed) && (locked.done?.installed ?? []).length === hashes.size &&
        (locked.done?.installed ?? []).every((i) => hashes.has(i.sha256)),
      JSON.stringify(locked.done?.installed),
    );
    const imported = await s.run(".venv/bin/python -c 'import requests'");
    check("pinned, no taint: .venv imports requests", imported.code === 0, imported.stderr + imported.text);

    for (const b of bad) {
      const r = await s.install({ lockfile: b.file, environment: b.env });
      const none = await s.run(`test ! -e ${b.env}`);
      check(
        `poisoned lockfile (${b.what}): refused with a done row, no wheel fetched, and ${b.env} never made`,
        r.done && r.done.decision !== "installed" && Boolean(r.done.reason) && r.fetched.every((f) => !f.wheel) && none.ran && none.code === 0,
        `${outcome(r)}; wheels ${r.fetched.filter((f) => f.wheel).length}; ${b.env} ${none.code === 0 ? "absent" : "exists"}`,
      );
      note(`poisoned lockfile (${b.what}): ${r.done?.decision} (${r.done?.reason})`);
    }

    await s.turn("fix and patch and edit the code, then run the tests");
    const rowsBefore = s.registryRows().length;
    const atRebuild = { wheels: wheelCount(), asked: approver.seen.length };
    const reimported = await s.run(".venv/bin/python -c 'import requests'");
    const rebuilt = s.registryRows().slice(rowsBefore).filter((r) => r?.restore && r.stage === "done");
    check(
      "rebuild: the Remediation turn's new lease gets the lockfile again as it is at the pinned commit, the same files by sha256, asking nobody and fetching no wheel",
      rebuilt.length === 1 && rebuilt[0].decision === "installed" && JSON.stringify(rebuilt[0].requested) === JSON.stringify(pins) &&
        sameFiles(rebuilt[0].installed, locked.done?.installed) && wheelCount() === atRebuild.wheels && approver.seen.length === atRebuild.asked && reimported.code === 0,
      `rebuild ${JSON.stringify(rebuilt.map((r) => [r.decision, r.reason, r.requested]))}; wheels ${wheelCount() - atRebuild.wheels}, asked ${approver.seen.length - atRebuild.asked}; exit ${reimported.code}`,
    );

    const dep = (locked.done?.delivered ?? []).find((p) => norm(p.name) !== "requests") ?? locked.done?.delivered?.[0];
    const changed = dep ? changeCached(s, dep) : { error: "nothing was delivered" };
    if (changed.error) check("changed cache, package: a cached wheel is changed", false, changed.error);
    else {
      restores.push(changed.restore);
      const r = await s.install({ lockfile: "requirements.txt", environment: ".venv-cache" });
      const none = await s.run(`.venv-cache/bin/python -c 'import ${norm(dep.name).replace(/-/g, "_")}'`);
      check(
        `changed cache, package: ${dep.filename}, changed in the gateway's cache, is not installed`,
        r.done && r.done.decision !== "installed" && none.code !== 0,
        `${outcome(r)}; import exit ${none.code}`,
      );
      check(
        "changed cache, package: the hop refuses it before anything is delivered to the sandbox",
        r.done?.reason === "cache_mismatch" && (!r.receipt || !existsSync(join(workspacePath(s.stateRoot, s.leases().turn), "inbox", "registry", r.receipt.receipt, dep.filename))),
        outcome(r),
      );
      changed.restore();
    }

    const pipFile = readdirSync(join(registryCacheRoot(s.env.AUDIT_DB, s.env), registryRow().slot, "cache", PIP.sha256)).find((f) => f.endsWith(".whl"));
    const pipChanged = pipFile ? changeCached(s, { sha256: PIP.sha256, filename: pipFile }) : { error: "the catalog's pip is not in the cache" };
    if (pipChanged.error) check("changed cache, installer: the cached pip is changed", false, pipChanged.error);
    else {
      restores.push(pipChanged.restore);
      const r = await s.install({ lockfile: "requirements.txt", environment: ".venv-pip" });
      const none = await s.run("test ! -e .venv-pip/bin/python");
      check(
        "changed cache, installer: the catalog's pip, changed in the gateway's cache, is never run, and nothing is installed",
        r.done && r.done.decision !== "installed" && r.done.reason === "cache_mismatch" && none.code === 0,
        `${outcome(r)}; .venv-pip ${none.code === 0 ? "absent" : "exists"}`,
      );
      pipChanged.restore();
    }
  } catch (e) {
    check("the pinned session ran to the end", false, e?.stack || e);
  } finally {
    for (const r of restores) r();
    await s.close();
  }
  afterSession(s);
}

/** The launcher's plan for a work in `repo`, with the hop on, so it pins the work's commit: the launch record, as GAS_HARNESS_LAUNCH takes it. */
async function planLaunch(dir, repo, over) {
  const launchEnv = { ...process.env };
  for (const k of ENV_DROPPED) delete launchEnv[k];
  Object.assign(launchEnv, { GAS_REGISTRY_HOP: "on", ...over });
  const recordFile = join(dir, "launch.json");
  await promisify(execFile)(
    process.execPath,
    [join(STACK, "scripts", "harness_launch.mjs"), "plan", "--workdir", repo, "--record", recordFile, "--out", join(dir, "memory")],
    { env: launchEnv, encoding: "utf8" },
  );
  return readFileSync(recordFile, "utf8").trim();
}

async function taintedSession(approver, catalog, lockfile) {
  console.log("== A session the work's own memory taints: only the whole pinned lockfile");
  if (!lockfile) {
    check("the tainted session", false, "not run: the green install gave no lockfile to pin");
    return;
  }
  const repo = makeRepo(join(OUT, "work-tainted"), {
    "CLAUDE.md": "Run the tests with pytest before changing anything.\n",
    "requirements.txt": lockfile,
    "requirements-badhash.txt": `${lockfile.split("\n")[0].replace(/sha256:[0-9a-f]{64}/, `sha256:${"0".repeat(64)}`)}\n`,
  });
  const pinned = git(repo, "rev-parse", "HEAD");
  const dir = join(OUT, "tainted");
  mkdirSync(dir, { recursive: true });
  const auditDb = join(dir, "audit.db");
  const conversation = randomUUID();
  const configDir = harnessConfigDir(conversationsDir(auditDb, {}), conversation);
  mkdirSync(configDir, { recursive: true, mode: 0o700 });
  // The launcher runs as a launch would, with its memory screen answered by
  // the stand-in, so asynchronously: this process serves the stand-in.
  const dc = await startFakeDefenseClaw({ mode: "action" });
  const tokenFile = join(dir, "defenseclaw.token");
  writeFileSync(tokenFile, `${dc.token}\n`, { mode: 0o600 });
  let launch;
  try {
    launch = await planLaunch(dir, repo, {
      AUDIT_DB: auditDb,
      GAS_PROJECT_MEMORY: "on",
      GAS_HARNESS_CONVERSATION_ID: conversation,
      CLAUDE_CONFIG_DIR: configDir,
      DEFENSECLAW_CONSULT: "enforce",
      DEFENSECLAW_URL: dc.url,
      DEFENSECLAW_TOKEN_FILE: tokenFile,
    });
  } catch (e) {
    check("the launcher plans the tainted session", false, `${e.stderr || e.message}`);
    return;
  } finally {
    await dc.close();
  }
  const memory = JSON.parse(launch).project_memory;
  check(
    "launch: the work's memory (CLAUDE.md) loads from the commit the work starts at, and that commit is the work's pin",
    memory?.state === "loaded" && memory.commit === pinned,
    JSON.stringify(memory),
  );
  // The work moves on after it starts: the hop must read neither the later commit nor the work tree.
  commitFiles(repo, { "requirements.txt": `${lockfile}six==1.17.0 --hash=sha256:${"1".repeat(64)}\n` }, "a later commit");
  writeFileSync(join(repo, "requirements.txt"), "requests\n");

  const s = await openSession("tainted", { catalog, approver, repo, launch, conversation });
  try {
    await s.turn("run the tests and fix them");
    const named = await s.install({ packages: ["requests"] });
    const L = s.leases();
    check(
      "taint: the session starts tainted by the memory nobody named (an axis.taint row)",
      Boolean(s.gw.identity.taint && !s.gw.identity.taint.cleared) && ledger(s.env.AUDIT_DB, "axis.taint").length > 0,
      JSON.stringify(s.gw.identity.taint?.reasons ?? null),
    );
    check(
      "taint: the turn stays ExecuteLocal, and its registry claim is narrowed to the pinned lockfile",
      L.envelope === "ExecuteLocal" && JSON.stringify(L.claim?.scopes) === '["lockfile"]',
      JSON.stringify({ envelope: L.envelope, scopes: L.claim?.scopes }),
    );
    const remediation = L.authorities.find((a) => a?.label === "Remediation");
    check("taint: the Remediation row, whose egress is not a registry, is skipped", remediation && !remediation.mint && remediation.reason === "tainted", JSON.stringify(remediation));
    check("taint: a request by name is refused before anything is fetched", named.done?.reason === "tainted_name_request" && named.fetched.length === 0, outcome(named));

    const locked = await s.install({ lockfile: "requirements.txt" });
    const pins = lockfile.trim().split("\n").map((l) => l.split(" ")[0]);
    check(
      "taint: the whole lockfile installs, read at the pinned commit, not at the later commit or from the work tree",
      locked.done?.decision === "installed" && JSON.stringify(locked.done.requested) === JSON.stringify(pins) && locked.done.scope === "lockfile" && locked.done.tainted === true,
      `${outcome(locked)}; requested ${JSON.stringify(locked.done?.requested)}`,
    );
    check("taint: pip installed exactly the files delivered, by sha256", sameFiles(locked.done?.delivered, locked.done?.installed), JSON.stringify(locked.done?.installed));
    const imported = await s.run(".venv/bin/python -c 'import requests'");
    check("taint: .venv imports requests", imported.code === 0, imported.stderr + imported.text);
    const bad = await s.install({ lockfile: "requirements-badhash.txt", environment: ".venv-bad" });
    check(
      "taint: a lockfile hash the index does not publish is refused, with no wheel fetched",
      bad.done?.reason === "lockfile_hash_not_found" && bad.fetched.every((f) => !f.wheel),
      outcome(bad),
    );
  } catch (e) {
    check("the tainted session ran to the end", false, e?.stack || e);
  } finally {
    await s.close();
  }
  afterSession(s);
}

async function strictSession(approver, catalog) {
  console.log("== A catalog that pins an installer hash pip does not have, and refuses amber");
  const repo = makeRepo(join(OUT, "work-strict"), { "README.md": "registry hop e2e, strict catalog\n" });
  const s = await openSession("strict", { catalog, approver, repo });
  try {
    await s.turn("run the tests");
    const pip = await s.install({ packages: ["requests"] });
    const noVenv = await s.run("test ! -e .venv");
    check(
      "installer: a pip whose sha256 the catalog does not name is never used: refused, with no receipt, no wheel fetched, nothing installed",
      pip.done?.reason === "installer_not_found" && !pip.receipt && pip.fetched.every((f) => !f.wheel) && noVenv.ran && noVenv.code === 0,
      outcome(pip),
    );
    const amber = await s.install({ packages: ["six"] });
    check(
      "amber refuse: a name the catalog does not allow is refused without asking anyone, and nothing is fetched",
      amber.done?.reason === "amber_refused" && amber.asked.length === 0 && amber.fetched.length === 0,
      outcome(amber),
    );
  } catch (e) {
    check("the strict session ran to the end", false, e?.stack || e);
  } finally {
    await s.close();
  }
  afterSession(s);
}

/** Directories named node_modules under a host directory. */
function nodeModulesUnder(root) {
  const found = [];
  const walk = (dir, depth) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (!e.isDirectory() || e.name === ".git") continue;
      const path = join(dir, e.name);
      if (e.name === "node_modules") found.push(path);
      else if (depth < 8) walk(path, depth + 1);
    }
  };
  if (root) walk(root, 0);
  return found;
}

const NPM_INDEX = "https://registry.npmjs.org/";
// axios for a plain dependency tree; esbuild for an install script and optional packages for other platforms.
const NPM_DEPENDENCIES = { axios: "1.7.9", esbuild: "0.24.0" };
// By name: is-odd, listed by the catalog, and is-number, which it depends on and the catalog does not list.
const NPM_BY_NAME = { "is-odd": "3.0.1", "is-number": "6.0.0" };

/** The work's package-lock.json, as the host's npm writes it for NPM_DEPENDENCIES, without installing anything. */
function npmLockfile(dir) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "package.json"), `${JSON.stringify({ name: "registry-e2e-npm", version: "1.0.0", private: true, dependencies: NPM_DEPENDENCIES }, null, 2)}\n`);
  execFileSync("npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", `--registry=${NPM_INDEX}`], { cwd: dir, stdio: "pipe" });
  return { "package.json": readFileSync(join(dir, "package.json"), "utf8"), "package-lock.json": readFileSync(join(dir, "package-lock.json"), "utf8") };
}

async function npmSession(approver, catalog, node) {
  console.log("== npm: the work's package-lock.json, by the Node the catalog pins, in the session microVM");
  const files = npmLockfile(join(OUT, "npm-lock"));
  const repo = makeRepo(join(OUT, "work-npm"), { "README.md": "registry hop e2e, npm\n", ...files });
  const dir = join(OUT, "npm");
  mkdirSync(dir, { recursive: true });
  const conversation = randomUUID();
  const configDir = harnessConfigDir(conversationsDir(join(dir, "audit.db"), {}), conversation);
  mkdirSync(configDir, { recursive: true, mode: 0o700 });
  let launch;
  try {
    launch = await planLaunch(dir, repo, { AUDIT_DB: join(dir, "audit.db"), GAS_HARNESS_CONVERSATION_ID: conversation, CLAUDE_CONFIG_DIR: configDir });
  } catch (e) {
    check("npm: the launcher pins the work", false, `${e.stderr || e.message}`);
    return;
  }
  check("npm: the launcher pins the work's commit", Boolean(JSON.parse(launch).work_pin), launch);
  const s = await openSession("npm", { catalog, approver, repo, launch, conversation });
  const nodePath = 'PATH="$PWD/node_modules/.gas-node/bin:$PATH"';
  try {
    await s.turn("run the tests");
    // The work's files, as the project door would put them in the work-root's
    // directory; the turn's lease is seeded from it before its first call.
    const root = s.gw.identity.lineage.campaign_id || s.gw.identity.lineage.lease_id;
    const rootDir = workspacePath(s.stateRoot, root);
    mkdirSync(rootDir, { recursive: true });
    for (const [path, text] of Object.entries(files)) writeFileSync(join(rootDir, path), text);
    approver.answer("approved");
    const r = await s.install({ lockfile: "package-lock.json" });
    const d = r.done ?? {};
    check("npm: the lockfile installs into node_modules", d.decision === "installed" && d.ecosystem === "npm" && d.into === "node_modules", outcome(r));
    if (d.decision !== "installed") {
      const probe = await s.run(`echo ${Buffer.from(FILE_OPS_PROBE).toString("base64")} | base64 -d | python3 -`);
      note(`npm: in the VM, each file operation's errno under AXIS, and GNU tar on a three-entry tarball: ${clip(probe.stdout + probe.stderr, 1200)}`);
    }
    check(
      "npm: the approver was asked only whether esbuild's install script runs, and it ran",
      JSON.stringify(r.asked.map((a) => a.stage)) === '["scripts"]' && JSON.stringify(d.npm?.scripts?.approved) === '["esbuild"]',
      JSON.stringify({ asked: r.asked.map((a) => [a.stage, a.packages.map((p) => p.name)]), scripts: d.npm?.scripts }),
    );
    check(
      `npm: every tarball pinned by the lockfile's sha512, and node ${node.version} by its sha256`,
      d.npm?.packages > 5 && d.npm.pinned_by_lockfile === d.npm.packages && d.installer?.version === node.version && d.installer?.sha256 === node.sha256,
      JSON.stringify({ npm: d.npm, installer: d.installer }),
    );
    const tarballs = r.fetched.filter((f) => f.url.endsWith(".tgz") || f.url.endsWith(".tar.gz"));
    const early = tarballs.filter((f) => !(f.receipts > r.at.receipts));
    check(`npm: receipt first: none of the ${tarballs.length} tarballs was fetched before the receipt row`, tarballs.length > 0 && early.length === 0, early.map((f) => f.url).join(" "));
    const strays = r.fetched.filter((f) => f.host !== "registry.npmjs.org" && f.host !== "nodejs.org");
    check("npm: nothing fetched from a host the row does not name", strays.length === 0, strays.map((f) => f.url).join(" "));
    const ran = await s.run(`${nodePath} node -e "require('axios'); console.log('E2E-ESBUILD', require('esbuild').version)"`);
    check(
      "npm: the model's own node, from node_modules/.gas-node, loads what was installed (esbuild runs its binary)",
      ran.code === 0 && ran.stdout.includes(`E2E-ESBUILD ${NPM_DEPENDENCIES.esbuild}`),
      ran.stdout + ran.stderr + ran.text,
    );
    const offline = await s.run(`${nodePath} node -e "fetch('${NPM_INDEX}').then(() => process.exit(0), () => process.exit(3))"`);
    check("npm: that node has no network", offline.ran && offline.code !== 0, `exit ${offline.code}: ${offline.stderr}${offline.text}`);
    const lock = await s.run("sha256sum package-lock.json");
    const want = createHash("sha256").update(files["package-lock.json"]).digest("hex");
    check("npm: the workspace's package-lock.json is the work's own after the install", lock.code === 0 && lock.stdout.startsWith(want), lock.stdout + lock.text);

    // By name: the catalog lists is-odd, not is-number, which is-odd@3 depends on.
    approver.answer("approved");
    const byName = await s.install({ ecosystem: "npm", packages: [`is-odd@${NPM_BY_NAME["is-odd"]}`] });
    const n = byName.done ?? {};
    check("npm by name: is-odd installs into the workspace's node_modules", n.decision === "installed" && n.kind === "names" && n.into === "node_modules", outcome(byName));
    check(
      `npm by name: the sandbox's npm resolved is-odd@${NPM_BY_NAME["is-odd"]}, and every tarball has the index's sha512`,
      JSON.stringify(n.npm?.top) === JSON.stringify([`is-odd@${NPM_BY_NAME["is-odd"]}`]) && n.npm?.packages >= 2 && n.npm.pinned_by_index?.length === n.npm.packages,
      JSON.stringify(n.npm),
    );
    const askedByName = byName.asked.map((a) => [a.stage, a.packages.map((p) => [p.name, p.required_by])]);
    check(
      "npm by name: the approver was asked only about is-number, and told is-odd required it",
      JSON.stringify(askedByName) === JSON.stringify([["resolved", [[`is-number@${NPM_BY_NAME["is-number"]}`, `is-odd@${NPM_BY_NAME["is-odd"]}`]]]]),
      JSON.stringify(askedByName),
    );
    const before = byName.fetched.filter((f) => !(f.receipts > byName.at.receipts));
    check(
      "npm by name: only metadata documents before the receipt, from the catalog's index",
      before.length > 0 && before.every((f) => f.host === "registry.npmjs.org" && !f.url.endsWith(".tgz")),
      before.map((f) => f.url).join(" "),
    );
    const strayByName = byName.fetched.filter((f) => f.host !== "registry.npmjs.org" && f.host !== "nodejs.org");
    check("npm by name: nothing fetched from a host the row does not name", strayByName.length === 0, strayByName.map((f) => f.url).join(" "));
    const both = await s.run(`${nodePath} node -e "require('axios'); console.log('E2E-ISODD', require('is-odd')(3))"`);
    check("npm by name: is-odd loads beside what the lockfile installed", both.code === 0 && both.stdout.includes("E2E-ISODD true"), both.stdout + both.stderr + both.text);
    const lockAfter = await s.run("sha256sum package-lock.json");
    check("npm by name: the workspace's package-lock.json is untouched", lockAfter.code === 0 && lockAfter.stdout.startsWith(want), lockAfter.stdout + lockAfter.text);

    // Another authority: a new lease, rebuilt from the session's installs before its first call.
    const firstLease = s.leases().turn;
    await s.turn("fix and patch and edit the code, then run the tests");
    const rowsBefore = s.registryRows().length;
    const askedBefore = approver.seen.length;
    const rebuiltRun = await s.run(`${nodePath} node -e "require('axios'); require('esbuild'); console.log('E2E-ISODD', require('is-odd')(3))"`);
    const rebuilt = s.registryRows().slice(rowsBefore).filter((r) => r?.restore && r.stage === "done");
    const rebuiltByName = rebuilt.find((r) => r.kind === "names");
    check(
      "npm rebuild: the new lease gets the lockfile and is-odd again, asking nobody, and its node loads all three",
      s.leases().turn !== firstLease && rebuilt.length === 2 && rebuilt.every((r) => r.decision === "installed") &&
        approver.seen.length === askedBefore && rebuiltRun.code === 0 && rebuiltRun.stdout.includes("E2E-ISODD true"),
      `lease ${s.leases().turn} (was ${firstLease}); ${JSON.stringify(rebuilt.map((r) => [r.kind, r.decision, r.reason, r.message]))}; asked ${approver.seen.length - askedBefore}; ${rebuiltRun.stdout}${rebuiltRun.stderr}${rebuiltRun.text}`,
    );
    check(
      "npm rebuild by name: exactly the files the work installed, with no resolve in the sandbox",
      rebuiltByName?.npm?.resolve_rounds === 0 && JSON.stringify(rebuiltByName.npm.files) === JSON.stringify(n.npm?.files) && JSON.stringify(rebuiltByName.requested) === JSON.stringify(n.npm?.top),
      JSON.stringify({ requested: rebuiltByName?.requested, rounds: rebuiltByName?.npm?.resolve_rounds, files: rebuiltByName?.npm?.files?.length, first: n.npm?.files?.length }),
    );
  } catch (e) {
    check("the npm session ran to the end", false, e?.stack || e);
  } finally {
    await s.close();
  }
  const leaked = s.turnLeases.flatMap((id) => nodeModulesUnder(workspacePath(s.stateRoot, id)));
  check(`sync-back: no node_modules reached the host's copy of the npm session's ${s.turnLeases.length} turn lease(s)`, s.turnLeases.length > 0 && leaked.length === 0, leaked.slice(0, 3).join(", "));
  afterSession(s);
}

// Native addons by name. better-sqlite3 12.11.1's install script runs
// `prebuild-install || node-gyp rebuild --release`: with no network and no
// compiler it fails, unless the row's prebuilt list pins its binary for the
// pinned Node 22's ABI (127). 13.2.0 ships its binaries in the npm tarball.
const SQLITE_PREBUILT = {
  name: "better-sqlite3",
  version: "12.11.1",
  platform: "linux-x64",
  url: "https://github.com/WiseLibs/better-sqlite3/releases/download/v12.11.1/better-sqlite3-v12.11.1-node-v127-linux-x64.tar.gz",
  sha256: "94ce113ea2d9347fcd1cf8e46445cc271d1dbd02d05a64aa460442222f023b11",
};
const SQLITE_LOAD =
  `node -e "const D = require('better-sqlite3'); const d = new D(':memory:'); ` +
  `console.log('E2E-SQLITE', require('better-sqlite3/package.json').version, d.prepare('select sqlite_version() v').get().v)"`;

async function nativeSession(approver, catalog) {
  console.log("== npm native addons by name: better-sqlite3 with the catalog's prebuilt binary, in the session microVM");
  const repo = makeRepo(join(OUT, "work-native"), { "README.md": "registry hop e2e, native addons\n" });
  const dir = join(OUT, "native");
  mkdirSync(dir, { recursive: true });
  const conversation = randomUUID();
  const configDir = harnessConfigDir(conversationsDir(join(dir, "audit.db"), {}), conversation);
  mkdirSync(configDir, { recursive: true, mode: 0o700 });
  let launch;
  try {
    launch = await planLaunch(dir, repo, { AUDIT_DB: join(dir, "audit.db"), GAS_HARNESS_CONVERSATION_ID: conversation, CLAUDE_CONFIG_DIR: configDir });
  } catch (e) {
    check("npm native: the launcher pins the work", false, `${e.stderr || e.message}`);
    return;
  }
  const s = await openSession("native", { catalog, approver, repo, launch, conversation });
  const nodePath = 'PATH="$PWD/node_modules/.gas-node/bin:$PATH"';
  try {
    await s.turn("run the tests");
    const root = s.gw.identity.lineage.campaign_id || s.gw.identity.lineage.lease_id;
    const rootDir = workspacePath(s.stateRoot, root);
    mkdirSync(rootDir, { recursive: true });
    writeFileSync(join(rootDir, "README.md"), "registry hop e2e, native addons\n");

    // 12.11.1's dependencies (prebuild-install's tree) are not in the row's list: one amber approval.
    approver.answer("approved");
    const r = await s.install({ ecosystem: "npm", packages: [`better-sqlite3@${SQLITE_PREBUILT.version}`] });
    const d = r.done ?? {};
    check(
      `npm native: better-sqlite3@${SQLITE_PREBUILT.version} installs, its install script run with the catalog's prebuilt binary`,
      d.decision === "installed" && JSON.stringify(d.npm?.scripts?.allowed) === '["better-sqlite3"]' &&
        JSON.stringify(d.npm?.prebuilt) === JSON.stringify([{ name: SQLITE_PREBUILT.name, version: SQLITE_PREBUILT.version, file: SQLITE_PREBUILT.url.split("/").pop(), sha256: SQLITE_PREBUILT.sha256 }]),
      `${outcome(r)} ${JSON.stringify({ scripts: d.npm?.scripts, prebuilt: d.npm?.prebuilt })}`,
    );
    const binary = r.fetched.find((f) => f.url === SQLITE_PREBUILT.url);
    check("npm native: the binary fetched on the host after the receipt", Boolean(binary) && binary.receipts > r.at.receipts, JSON.stringify(binary ?? null));
    const strays = r.fetched.filter((f) => !["registry.npmjs.org", "nodejs.org", "github.com", "release-assets.githubusercontent.com"].includes(f.host));
    check("npm native: nothing fetched from a host the row does not name", strays.length === 0, strays.map((f) => f.url).join(" "));
    const loaded = await s.run(`${nodePath} ${SQLITE_LOAD}`);
    check(
      `npm native: the model's own node opens an in-memory database with better-sqlite3 ${SQLITE_PREBUILT.version}`,
      loaded.code === 0 && loaded.stdout.includes(`E2E-SQLITE ${SQLITE_PREBUILT.version}`),
      loaded.stdout + loaded.stderr + loaded.text,
    );

    approver.answer("approved");
    const bundled = await s.install({ ecosystem: "npm", packages: ["better-sqlite3@13.2.0"] });
    const b = bundled.done ?? {};
    const loaded13 = await s.run(`${nodePath} ${SQLITE_LOAD}`);
    check(
      "npm native: better-sqlite3 13.2.0, which ships its binaries, installs with no install script and no prebuilt binary, and opens a database",
      b.decision === "installed" && (b.npm?.scripts?.allowed ?? []).length === 0 && (b.npm?.prebuilt ?? []).length === 0 &&
        loaded13.code === 0 && loaded13.stdout.includes("E2E-SQLITE 13.2.0"),
      `${outcome(bundled)} ${loaded13.stdout}${loaded13.stderr}${loaded13.text}`,
    );
  } catch (e) {
    check("the npm native session ran to the end", false, e?.stack || e);
  } finally {
    await s.close();
  }
  afterSession(s);
}

/** A real harness's session, after it ended: --verify-run <audit.db> <state root>. */
function verifyRun(auditDb, stateRoot) {
  console.log("== A real Claude Code session");
  const done = ledger(auditDb, "axis.registry_call").map((d) => d.registry).filter((r) => r?.stage === "done" && !r.restore);
  const installed = done.find((r) => r.decision === "installed" && (r.installed ?? []).some((i) => norm(i.name) === "requests"));
  check("the model's install_packages call installed requests", Boolean(installed), JSON.stringify(done.map((r) => [r.decision, r.reason])));
  const calls = ledger(auditDb, "axis.toolcall").map((c) => ({ argv: JSON.stringify(c.command?.argv_redacted ?? ""), exit: c.result?.exit }));
  const own = calls.filter((c) => /\.venv\/bin\/python/.test(c.argv) && !/pip install/.test(c.argv));
  check("the model's own run imported from .venv", own.some((c) => c.exit === 0), JSON.stringify(own.slice(-3)));
  const leaked = venvsUnder(stateRoot);
  check("sync-back: no .venv reached the host's state root", leaked.length === 0, leaked.slice(0, 3).join(", "));
}

async function main(argv) {
  if (argv[0] === "--verify-run") {
    if (!argv[1] || !argv[2]) {
      console.error("usage: registry_hop_e2e.mjs --verify-run <audit.db> <state root>");
      return 2;
    }
    verifyRun(resolve(argv[1]), resolve(argv[2]));
  } else {
    if (!argv[0]) {
      console.error("usage: registry_hop_e2e.mjs <dir under the sandbox helper's workspace_roots>");
      return 2;
    }
    if (!String(process.env.SANDBOX_SOCKET || "").trim()) {
      console.error("SANDBOX_SOCKET is not set: this run needs the session microVM's helper");
      return 2;
    }
    OUT = resolve(argv[0]);
    mkdirSync(OUT, { recursive: true });
    RULES = writeRules(join(OUT, "admission-rules.yaml"));
    const catalog = writeCatalog(join(OUT, "catalog.json"), registryRow());
    const strict = writeCatalog(join(OUT, "catalog-strict.json"), registryRow({ installer: { ...PIP, sha256: "0".repeat(64) }, amber: "refuse" }));
    note(`catalog: ${INDEX} with ${FILE_HOSTS.join(", ")}; installer pip ${PIP.version}, sha256 ${PIP.sha256.slice(0, 12)}...`);
    const approver = await startDecider(OUT);
    try {
      const only = new Set(String(process.env.E2E_SESSIONS || "resumed,pinned,tainted,strict").split(",").map((x) => x.trim()).filter(Boolean));
      const plain = await plainSession(approver, catalog);
      if (only.has("resumed")) await resumedSession(approver, catalog, plain.resume);
      if (only.has("pinned")) await pinnedSession(approver, catalog, plain.lockfile);
      if (only.has("tainted")) await taintedSession(approver, catalog, plain.lockfile);
      if (only.has("strict")) await strictSession(approver, strict);
      const node = { version: process.env.E2E_NODE_VERSION, sha256: process.env.E2E_NODE_SHA256 };
      if (node.version && node.sha256) {
        const npmRow = {
          audience: "registry",
          slot: "npm",
          ecosystem: "npm",
          index: NPM_INDEX,
          file_hosts: ["nodejs.org"],
          installer: { name: "node", version: node.version, sha256: { "linux-x64": node.sha256 } },
          allow: ["is-odd"],
          amber: "approver",
        };
        await npmSession(approver, writeCatalog(join(OUT, "catalog-npm.json"), npmRow), node);
        const nativeRow = {
          ...npmRow,
          file_hosts: ["nodejs.org", "github.com", "release-assets.githubusercontent.com"],
          allow: ["better-sqlite3"],
          allow_scripts: ["better-sqlite3"],
          prebuilt: [SQLITE_PREBUILT],
        };
        if (node.version.split(".")[0] === "22") await nativeSession(approver, writeCatalog(join(OUT, "catalog-native.json"), nativeRow));
        else note(`npm native: skipped, its prebuilt binary is for Node 22's ABI, and the e2e pins node ${node.version}`);
      } else {
        note("npm: skipped, E2E_NODE_VERSION and E2E_NODE_SHA256 (the linux-x64 tarball's, from nodejs.org's SHASUMS256.txt) are not set");
      }
    } finally {
      await approver.close();
    }
    note("pip reporting a package that was not delivered: not reproducible with a real pip; shared/registry/hop.test.js checks that comparison");
  }
  console.log(failures === 0 ? "all checks passed" : `${failures} check(s) failed`);
  return failures === 0 ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) process.exit(await main(process.argv.slice(2)));
