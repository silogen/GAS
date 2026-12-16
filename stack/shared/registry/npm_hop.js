// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One install_packages call against an npm row: the work's package-lock.json,
// read at its pinned commit, installed into node_modules beside it, by the
// Node release (and its npm) the catalog pins, in the sandbox with no
// network. In order: the request's own refusals; the consult; the sandbox's
// platform; the plan (npm_lockfile.js) and its classes; the sha512 the index
// publishes for what the lockfile does not pin, under lock_hashes: registry;
// the approver, for amber entries and for install scripts the catalog does not
// allow; the receipt, before any tarball is fetched; the leases checked live
// (deps.stillLive); the fetch into quarantine, each tarball checked against
// its sha512 and Node against its sha256; the leases checked live again;
// delivery into the turn lease's inbox with the pinned copy of the lockfile;
// the install; and the record. npm ci may stop on a metadata document it reads
// to check peer ranges: the host fetches it from the index and the install
// runs again, at most MAX_ROUNDS times. A tarball it stops on is a refusal.
//
// Packages by name: the approver for names the catalog does not list, before
// the index is asked about them; the host fetches the metadata documents the
// tree most likely needs (npm_resolve.js guessTree); the receipt; the sandbox's
// npm resolves them offline into a lockfile, asking for more documents for
// at most MAX_RESOLVE_ROUNDS rounds; the host keeps only its paths and
// versions and builds the lockfile it installs from the documents it fetched
// (hostLockfile); then as for a lockfile, installed in a scratch project and
// moved into the workspace's node_modules.

import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";

import { documentUrl, parseNpmLockfile, pinnedLockfile, planNpmLockfile, tarballUrl, wantedFrom } from "./npm_lockfile.js";
import { guessTree, hostLockfile, MAX_NAMES, parseNpmSpec, requiredBy, ROOT_NAME } from "./npm_resolve.js";
import { limitsFor } from "./quarantine.js";
import { RegistryRefusal, refuse } from "./refusal.js";
import { requestKind } from "./resolve.js";

const REPO_PATH = /^(?!\/)(?!.*(?:^|\/)\.\.?(?:\/|$))[A-Za-z0-9._/-]{1,200}$/;
const SANDBOX_SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "npm_sandbox.cjs");
const UNPACK_SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "npm_unpack.py");
const MAX_ROUNDS = 3;
// Each round of a resolve finds the documents of one more level of the tree that guessTree missed.
const MAX_RESOLVE_ROUNDS = 8;
const MAX_DOCUMENTS = 1000;
const POOL = 8;
export const INSTALLED_MARKER = "GAS-INSTALLED ";
const RESOLVED_MARKER = "GAS-RESOLVED ";
/** Where the pinned Node stays after the install, for the model's own npm and node: npm leaves dot-folders in node_modules alone, and sync-back never brings node_modules home. */
export const NODE_DIR = "node_modules/.gas-node";
const MACHINES = { x86_64: "x64", amd64: "x64", aarch64: "arm64", arm64: "arm64" };
// The two forms of a metadata document npm asks for: npm 10 the abbreviated one, npm 11 the full one.
const FORMS = [
  { form: "abbreviated", accept: "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*", type: "application/vnd.npm.install-v1+json" },
  { form: "full", accept: "application/json", type: "application/json" },
];

const quoted = (s) => `'${String(s).replace(/'/g, "")}'`;
const sha256Hex = (text) => createHash("sha256").update(text).digest("hex");
const hexOf = (b64) => Buffer.from(b64, "base64").toString("hex");
const label = (p) => `${p.name}@${p.version}`;

/** `fn` over `items`, POOL at a time; the first failure stops what has not started. */
async function pool(items, fn) {
  let next = 0;
  let failed = false;
  await Promise.all(
    Array.from({ length: Math.min(POOL, items.length) }, async () => {
      while (!failed && next < items.length) {
        try {
          await fn(items[next++]);
        } catch (e) {
          failed = true;
          throw e;
        }
      }
    }),
  );
}

/** The sandbox's platform, from the hop's FACTS_COMMAND: npm's os/cpu/libc, and Node's tarball name for it. */
export function platformFrom(facts) {
  const cpu = MACHINES[String(facts?.machine ?? "").toLowerCase()];
  if (!cpu || !Array.isArray(facts?.glibc)) return null;
  return { os: "linux", cpu, libc: "glibc", node: `linux-${cpu}` };
}

const T = ".axis-tmp/gas-npm";
/** A scratch project of the call's own, for an install by name: its package.json asks for what the model did. */
const WORK = `${T}/work`;

/** Every call's start: the pinned Node unpacked, npm offline with no config, no install script and no shell for one, and the delivered metadata in its cache. */
function prelude(D, node) {
  return [
    "mkdir -p .axis-tmp",
    `rm -rf ${T}`,
    `mkdir -p ${T}/node`,
    // npm refuses one file as both its user and its global config.
    `: > ${T}/user.npmrc && : > ${T}/global.npmrc`,
    `python3 ${D}/npm_unpack.py ${D}/${quoted(node)} ${T}/node`,
    `export PATH="$PWD/${T}/node/bin:$PATH" TMPDIR="$PWD/.axis-tmp" npm_config_cache="$PWD/${T}/cache" ` +
      `npm_config_userconfig="$PWD/${T}/user.npmrc" npm_config_globalconfig="$PWD/${T}/global.npmrc" npm_config_offline=true npm_config_audit=false ` +
      "npm_config_fund=false npm_config_update_notifier=false npm_config_ignore_scripts=true npm_config_script_shell=/bin/false",
  ];
}

/**
 * The install, run in the sandbox from the workspace's top with no network:
 * the prelude; the delivered tarballs put in the call's cache; npm ci on the
 * pinned copy of the lockfile, either in place of the workspace's (put back
 * whatever npm ci did) or, for an install by name (`scratch`), in a scratch
 * project; the report of what it installed; the install scripts the catalog
 * or the approver allows; a scratch project's node_modules merged into the
 * workspace's; and the Node kept in NODE_DIR.
 */
export function npmInstallCommand({ drop, dir, node, scripts = [], prebuilt = [], tarballs = true, scratch = false }) {
  const D = quoted(drop);
  const L = quoted(posix.join(dir, "package-lock.json"));
  const at = scratch ? WORK : quoted(dir);
  // prebuild-install takes a delivered binary from here before it would download one.
  const local = prebuilt.length ? `P="$PWD"/${D}/p && ` : "";
  const env = [...new Set(prebuilt)].map((name) => `${prebuiltEnv(name)}="$P" `).join("");
  const ci = scratch
    ? [`mkdir -p ${WORK}`, `cp ${D}/package.json ${D}/package-lock.json ${WORK}/`, `(cd ${WORK} && npm ci --loglevel=warn)`]
    : [
        `{ if [ -e ${L} ]; then cp ${L} ${T}/lock.before; fi; }`,
        `cp ${D}/package-lock.json ${L}`,
        `{ (cd ${quoted(dir)} && npm ci --loglevel=warn); s=$?; if [ -e ${T}/lock.before ]; then cp ${T}/lock.before ${L}; else rm -f ${L}; fi; test $s -eq 0; }`,
      ];
  const rebuild = scripts.length
    ? [`(${local}cd ${at} && ${env}npm_config_ignore_scripts=false npm_config_script_shell=/bin/sh npm rebuild ${scripts.map(quoted).join(" ")} --loglevel=warn)`]
    : [];
  const target = quoted(posix.join(dir, "node_modules"));
  return [
    ...prelude(D, node),
    ...(tarballs ? [`npm cache add ${D}/t/*.tgz --loglevel=error >/dev/null`] : []),
    `node ${D}/npm_sandbox.cjs seed ${D}`,
    ...ci,
    `node ${D}/npm_sandbox.cjs report ${D} ${at}`,
    ...rebuild,
    `mkdir -p ${target}`,
    ...(scratch ? [`node ${D}/npm_sandbox.cjs merge ${WORK}/node_modules ${target}`] : []),
    `rm -rf ${quoted(posix.join(dir, NODE_DIR))}`,
    `mv ${T}/node ${quoted(posix.join(dir, NODE_DIR))}`,
  ].join(" && ");
}

/** The variable prebuild-install reads for a package's folder of local prebuilt binaries. */
export const prebuiltEnv = (name) => `npm_config_${name.replace(/[^a-zA-Z0-9]/g, "_").replace(/^_/, "")}_local_prebuilds`;

/** An install by name's resolve, in the sandbox with no network: npm writes the scratch project's lockfile from the delivered metadata, and prints it. */
export function npmResolveCommand({ drop, node }) {
  const D = quoted(drop);
  return [
    ...prelude(D, node),
    `node ${D}/npm_sandbox.cjs seed ${D}`,
    `mkdir -p ${WORK}`,
    `cp ${D}/package.json ${WORK}/`,
    `(cd ${WORK} && npm install --package-lock-only --loglevel=warn)`,
    `node ${D}/npm_sandbox.cjs resolved ${WORK}`,
  ].join(" && ");
}

const SHA512_B64 = /^[A-Za-z0-9+/]{86}==$/;
const unpinned = () => refuse("restore_unpinned", "the work's record of this install does not name each file it installed, so the rebuild installs nothing");

/** A rebuild's files, lockfile path → { version, sha512, entry }: each a path under node_modules with a version and, unless bundled in its parent, a sha512; or refused. */
function exactNpmFiles(list) {
  const out = new Map();
  for (const f of Array.isArray(list) ? list : []) {
    const bundled = f?.inBundle === true;
    if (typeof f?.path !== "string" || !f.path.startsWith("node_modules/") || typeof f.version !== "string" || out.has(f.path)) throw unpinned();
    if (!bundled && !SHA512_B64.test(f.sha512 ?? "")) throw unpinned();
    const entry = { version: f.version };
    for (const k of ["inBundle", "optional", "dev", "peer"]) if (f[k] === true) entry[k] = true;
    out.set(f.path, { version: f.version, sha512: bundled ? null : f.sha512, entry });
  }
  if (!out.size) throw unpinned();
  return out;
}

/** What a rebuild takes again: each path of the host's lockfile, its version, its sha512 and how npm placed it. */
function filesOf(text) {
  return Object.entries(JSON.parse(text).packages)
    .filter(([path]) => path !== "")
    .map(([path, e]) => {
      const f = { path, version: e.version, sha512: /^sha512-(\S+)$/.exec(e.integrity ?? "")?.[1] ?? null };
      for (const k of ["inBundle", "optional", "dev", "peer"]) if (e[k] === true) f[k] = true;
      return f;
    });
}

function resolvedFrom(stdout) {
  const line = String(stdout || "")
    .split("\n")
    .reverse()
    .find((l) => l.startsWith(RESOLVED_MARKER));
  return line ? Buffer.from(line.slice(RESOLVED_MARKER.length).trim(), "base64").toString("utf8") : null;
}

function installedFrom(stdout) {
  const line = String(stdout || "")
    .split("\n")
    .reverse()
    .find((l) => l.startsWith(INSTALLED_MARKER));
  if (!line) return null;
  try {
    const r = JSON.parse(line.slice(INSTALLED_MARKER.length));
    return Number.isSafeInteger(r?.installed) && Number.isSafeInteger(r?.unexpected_count) ? r : null;
  } catch {
    return null;
  }
}

/**
 * @param {{ packages?: string[], lockfile?: string, environment?: string }} args the model's request
 * @param {object} deps as runRegistryHop's, with `fetcher` (the row's hosts) in place of `index`
 * @returns {Promise<{ ok: boolean, text: string, record: object }>}
 */
export async function runNpmHop(args, deps) {
  const { registry, fetcher } = deps;
  const rec = {
    registry: registry.slot,
    ecosystem: "npm",
    scope: deps.scope,
    tainted: Boolean(deps.tainted),
    kind: "lockfile",
    environment: null,
    into: null,
    requested: [],
    approvals: [],
    consult: null,
    npm: null,
    receipt: null,
    delivered: [],
    installed: [],
    installer: null,
    decision: null,
    reason: null,
  };
  const narrowed = Boolean(deps.tainted) || deps.scope === "lockfile";
  const limits = (name) => limitsFor(registry, name);

  async function approveOrRefuse(stage, items) {
    if (narrowed) throw refuse("tainted_amber", `this session installs only what the work's lockfile pins, and these are not green: ${items.map((i) => `${i.name} (${i.why})`).join(", ")}`);
    if (registry.amber === "refuse") throw refuse("amber_refused", `the catalog refuses what it does not allow: ${items.map((i) => `${i.name} (${i.why})`).join(", ")}`);
    const d = await deps.approve({ stage, items });
    rec.approvals.push({ stage, items: items.length, decision: d.decision, approver: d.approver ?? null });
    if (d.decision !== "approved") throw refuse("not_approved", `the approver did not approve it (${d.decision}${d.reason ? `: ${d.reason}` : ""})`);
  }

  /** Install scripts the catalog does not allow: the approver may let them run; otherwise they stay off, and the install goes on. */
  async function scriptsApproved(items) {
    if (!items.length || narrowed || registry.amber === "refuse") return false;
    try {
      await approveOrRefuse("scripts", items);
      return true;
    } catch (e) {
      if (e instanceof RegistryRefusal) return false;
      throw e;
    }
  }

  async function fetchDocument(url, name, accept) {
    const l = limits(name);
    const got = await fetcher.get(url, { accept, maxBytes: l.max_bytes, timeoutMs: l.timeout_ms });
    return got.body;
  }

  // Metadata documents for the sandbox's npm cache: fetched before the drop
  // exists (an install by name's guesses come before the receipt), written
  // into it before each sandbox call.
  const held = [];
  const documents = [];
  const docs = new Map();
  /** Both forms of a package's metadata document, held for the sandbox; the abbreviated one parsed, returned. */
  async function takeDocument(name) {
    const url = documentUrl(registry.index, name);
    let parsed = null;
    for (const f of FORMS) {
      const body = await fetchDocument(url, name, f.accept);
      if (f.form === "abbreviated") {
        try {
          parsed = JSON.parse(body.toString("utf8"));
        } catch {
          throw refuse("index_bad_document", `the catalog's index gave ${name} a metadata document that is not JSON`);
        }
      }
      held.push({ url, accept: f.accept, type: f.type, body });
    }
    return parsed;
  }
  function writeHeld(drop) {
    for (const d of held.splice(0)) {
      const file = `${sha256Hex(`${d.url} ${d.accept}`).slice(0, 32)}.json`;
      writeFileSync(join(drop.host, "metadata", file), d.body, { mode: 0o600 });
      documents.push({ url: d.url, accept: d.accept, type: d.type, file });
    }
    writeFileSync(join(drop.host, "metadata.json"), JSON.stringify(documents), { mode: 0o600 });
  }
  /** The drop: the inbox directories, the pinned Node and the sandbox's scripts. */
  function startDrop(drop, nodeIn, nodeFile) {
    mkdirSync(join(drop.host, "t"), { recursive: true, mode: 0o700 });
    mkdirSync(join(drop.host, "metadata"), { recursive: true, mode: 0o700 });
    copyFileSync(nodeIn.path, join(drop.host, nodeFile));
    copyFileSync(SANDBOX_SCRIPT, join(drop.host, "npm_sandbox.cjs"));
    copyFileSync(UNPACK_SCRIPT, join(drop.host, "npm_unpack.py"));
    return drop;
  }

  try {
    const kind = requestKind({ tainted: narrowed, packages: args.packages, lockfile: args.lockfile });
    rec.kind = kind;
    if (args.environment != null) throw refuse("bad_request", "an npm install goes to node_modules; it takes no environment");
    const listed = new Set((registry.allow ?? []).map((a) => a.name));
    let dir = ".";
    let text = null;
    let parsed = null;
    let requested = [];
    const approvedNames = new Set();
    if (kind === "lockfile") {
      if (!REPO_PATH.test(args.lockfile) || posix.basename(args.lockfile) !== "package-lock.json") {
        throw refuse("bad_request", `the lockfile is a package-lock.json in the repository, not ${args.lockfile}`);
      }
      dir = posix.dirname(args.lockfile);
      rec.requested = [args.lockfile];
      text = await deps.readLockfile(args.lockfile);
      try {
        parsed = parseNpmLockfile(text);
      } catch (e) {
        throw refuse("bad_lockfile", `${args.lockfile} at the work's pinned commit: ${e.message}`);
      }
    } else {
      if (args.packages.length > MAX_NAMES) throw refuse("bad_request", `at most ${MAX_NAMES} packages in one request`);
      requested = args.packages.map((s) => {
        try {
          return parseNpmSpec(s);
        } catch (e) {
          throw refuse("bad_request", e.message);
        }
      });
      if (new Set(requested.map((r) => r.name)).size !== requested.length) throw refuse("bad_request", "each package once in one request");
      rec.requested = requested.map((r) => `${r.name}@${r.range}`);
      // Before the index is asked anything.
      const unknown = requested.filter((r) => !listed.has(r.name));
      if (unknown.length) {
        await approveOrRefuse("names", unknown.map((r) => ({ name: r.name, class: "amber", why: "not in the catalog's list" })));
        for (const r of unknown) approvedNames.add(r.name);
      }
    }
    rec.into = posix.join(dir, "node_modules");

    const consultCommand = kind === "lockfile" ? `npm ci --ignore-scripts # ${quoted(args.lockfile)}` : `npm install --ignore-scripts ${rec.requested.map(quoted).join(" ")}`;
    const verdict = await deps.consult(consultCommand);
    rec.consult = verdict;
    if (verdict.verdict === "refuse") throw refuse("consult_refused", `the policy authority refused it${verdict.reason ? `: ${verdict.reason}` : ""}`);
    if (verdict.verdict === "hold") await approveOrRefuse("consult", rec.requested.map((name) => ({ name, why: verdict.reason || "held by the policy authority" })));

    const platform = platformFrom(await deps.guest());
    if (!platform) throw refuse("guest_unknown", "the sandbox did not say which platform it runs");
    const nodeSha = registry.installer.sha256[platform.node];
    if (!nodeSha) throw refuse("installer_platform", `the catalog pins no node ${registry.installer.version} for ${platform.node}`);
    const nodeFile = `node-v${registry.installer.version}-${platform.node}.tar.gz`;
    const node = { name: "node", version: registry.installer.version, filename: nodeFile, sha256: nodeSha };
    rec.installer = node;
    const admitNode = async () => {
      const nodeUrl = `https://nodejs.org/dist/v${node.version}/${nodeFile}`;
      const got = await deps.quarantine.admit(
        { name: "node", version: node.version, key: "node", kind: "node", file: { filename: nodeFile, url: nodeUrl, sha256: nodeSha } },
        { registry, limits: { max_bytes: Math.max(registry.limits.max_bytes, 128 * 1024 * 1024), timeout_ms: Math.max(registry.limits.timeout_ms, 300_000) } },
      );
      if (got.findings.length) throw refuse("installer_held", `the catalog's node did not pass the quarantine: ${got.findings.join("; ")}`);
      return got;
    };

    // An install by name: npm resolves in the sandbox, so the receipt and Node come first; only metadata before them.
    let receipt = null;
    let drop = null;
    let top = [];
    let resolveRounds = 0;
    const exact = kind === "names" && deps.exact !== undefined ? exactNpmFiles(deps.exact) : null;
    if (exact) {
      // A rebuild: the paths and versions the work installed, each to be the same file; npm resolves nothing.
      for (const r of requested) {
        const e = exact.get(`node_modules/${r.name}`);
        if (!e || e.version !== r.range) throw refuse("restore_changed", `${r.name}@${r.range} is not what the work installed, so the rebuild installs nothing`);
      }
      const names = [...new Set([...exact.keys()].map((p) => p.slice(p.lastIndexOf("node_modules/") + "node_modules/".length)))];
      if (names.length > MAX_DOCUMENTS) throw refuse("resolve_too_large", `the work's install names more than ${MAX_DOCUMENTS} packages`);
      await pool(names, async (name) => docs.set(name, await takeDocument(name)));
    } else if (kind === "names") {
      await guessTree(requested, { docs, fetchDoc: takeDocument, max: MAX_DOCUMENTS, pool });
    }
    if (kind === "names") {
      receipt = await deps.receipt({ kind: "names", requested: rec.requested, installer: node, into: rec.into });
      rec.receipt = receipt.id;
      drop = startDrop(deps.dropDir(receipt.id), await admitNode(), nodeFile);
      const root = { name: ROOT_NAME, version: "0.0.0", private: true, dependencies: Object.fromEntries(requested.map((r) => [r.name, r.range])) };
      writeFileSync(join(drop.host, "package.json"), `${JSON.stringify(root, null, 2)}\n`, { mode: 0o600 });
      let resolved = exact ? JSON.stringify({ packages: Object.fromEntries([...exact].map(([path, e]) => [path, e.entry])) }) : null;
      while (!resolved) {
        if (++resolveRounds > MAX_RESOLVE_ROUNDS) throw refuse("resolve_failed", `npm did not resolve ${rec.requested.join(", ")} in ${MAX_RESOLVE_ROUNDS} rounds`);
        writeHeld(drop);
        const out = await deps.install(npmResolveCommand({ drop: drop.guest, node: nodeFile }));
        if (out.blocked) throw refuse("install_blocked", out.blocked);
        resolved = out.code === 0 ? resolvedFrom(out.stdout) : null;
        if (resolved) break;
        const output = `${out.stdout ?? ""}\n${out.stderr ?? ""}`;
        const wanted = wantedFrom(output, registry.index);
        if (wanted.other.length) throw refuse("resolve_failed", `npm asked for what is not a metadata document on the catalog's index: ${wanted.other.slice(0, 3).join(", ")}`);
        const fresh = wanted.documents.filter((d) => !docs.has(d.name));
        if (!fresh.length) throw refuse("resolve_failed", `npm could not resolve ${rec.requested.join(", ")}: ${output.trim().split("\n").slice(-3).join(" ")}`);
        await guessTree(fresh.map((d) => ({ name: d.name, range: "latest" })), { docs, fetchDoc: takeDocument, max: MAX_DOCUMENTS, pool });
      }
      let host;
      try {
        host = hostLockfile(resolved, { docs, requested, index: registry.index });
      } catch (e) {
        if (exact && e instanceof RegistryRefusal) throw refuse("restore_file_gone", `${registry.index} no longer publishes what the work installed (${e.message}), so the rebuild installs nothing`);
        throw e;
      }
      text = host.text;
      top = host.top;
      if (exact) {
        for (const [path, e] of Object.entries(JSON.parse(text).packages)) {
          const was = exact.get(path);
          if (path !== "" && was?.sha512 && e.integrity !== `sha512-${was.sha512}`) {
            throw refuse("restore_file_gone", `${registry.index} no longer serves the file of ${path.slice(path.lastIndexOf("node_modules/") + 13)}@${e.version} the work installed, so the rebuild installs nothing`);
          }
        }
      }
      parsed = parseNpmLockfile(text);
    }

    const plan = planNpmLockfile(parsed, { registry, platform });
    if (kind === "names") {
      const by = requiredBy(text);
      for (const p of plan.packages) {
        if (listed.has(p.name)) Object.assign(p, { class: "green", why: "in the catalog's list" });
        else if (approvedNames.has(p.name)) Object.assign(p, { class: "green", why: "approved by name" });
        else Object.assign(p, { class: "amber", why: "not in the catalog's list", required_by: by.get(p.name) ?? null });
      }
    }
    for (const p of plan.packages) {
      if (p.source === "git") throw refuse("lockfile_git", `${label(p)} comes from git (${p.url}); the hop does not take git dependencies yet`);
      if (p.pin === "approval") throw refuse("lockfile_url_unpinned", `${label(p)} is a tarball by URL with no sha512 in the work's lockfile`);
    }
    const byIndex = plan.packages.filter((p) => p.pin === "index");
    if (byIndex.length && narrowed) {
      throw refuse("tainted_index_pin", `this session installs only what the work's lockfile pins, and it pins no sha512 for ${byIndex.slice(0, 5).map(label).join(", ")}${byIndex.length > 5 ? ", ..." : ""}`);
    }
    const amber = plan.packages.filter((p) => p.class !== "green");
    if (amber.length) await approveOrRefuse("resolved", amber.map((p) => ({ name: label(p), class: p.class, why: p.why, required_by: p.required_by ?? null })));

    const published = new Map();
    await pool([...new Set(byIndex.map((p) => p.name))], async (name) => {
      const doc = JSON.parse((await fetchDocument(documentUrl(registry.index, name), name, FORMS[0].accept)).toString("utf8"));
      published.set(name, doc?.versions ?? {});
    });
    const files = plan.packages.map((p) => {
      const url = p.source === "url" ? p.url : tarballUrl(registry.index, p.name, p.version);
      let sha512 = p.sha512;
      if (p.pin === "index") {
        sha512 = /(?:^|\s)sha512-([A-Za-z0-9+/]{86}==)/.exec(published.get(p.name)?.[p.version]?.dist?.integrity ?? "")?.[1] ?? null;
        if (!sha512) throw refuse("index_hash_missing", `the catalog's index publishes no sha512 for ${label(p)}`);
      }
      return { ...p, url, sha512, filename: `${hexOf(sha512).slice(0, 32)}.tgz` };
    });

    const ask = files.filter((p) => p.scripts === "ask");
    const allowed = [...new Set(files.filter((p) => p.scripts === "allowed").map((p) => p.name))];
    const askedNames = [...new Set(ask.map((p) => p.name))];
    const approvedScripts = (await scriptsApproved(askedNames.map((name) => ({ name, class: "amber", why: "runs an install script" })))) ? askedNames : [];
    const scripts = [...allowed, ...approvedScripts].sort();
    // Only for a package of that version whose install script runs: nothing else would look for one.
    const prebuilt = (registry.prebuilt ?? [])
      .filter((e) => e.platform === platform.node && scripts.includes(e.name) && files.some((p) => p.name === e.name && p.version === e.version))
      .map((e) => ({ ...e, file: decodeURIComponent(new URL(e.url).pathname.split("/").pop()) }));
    if (Array.isArray(deps.exactPrebuilt)) {
      const key = (e) => `${e?.name}@${e?.version} ${e?.sha256}`;
      const want = new Set(deps.exactPrebuilt.map(key));
      const got = new Set(prebuilt.map(key));
      if (want.size !== got.size || [...want].some((k) => !got.has(k))) {
        throw refuse("restore_changed", `the catalog's prebuilt binaries for this install are not the ones the work installed (${[...want].join(", ") || "none"}), so the rebuild installs nothing`);
      }
    }

    rec.npm = {
      packages: files.length,
      skipped: plan.skipped.length,
      // An install by name's sha512s are all the index's, checked by the host as it built the lockfile.
      pinned_by_lockfile: kind === "lockfile" ? files.filter((p) => p.pin === "lockfile").length : 0,
      pinned_by_index: kind === "lockfile" ? byIndex.map(label) : files.map(label),
      amber: amber.map(label),
      scripts: { allowed, approved: approvedScripts, off: askedNames.filter((n) => !approvedScripts.includes(n)) },
      prebuilt: prebuilt.map((e) => ({ name: e.name, version: e.version, file: e.file, sha256: e.sha256 })),
      lockfile_sha256: sha256Hex(text),
      pinned_sha256: null,
      metadata: [],
      rounds: 0,
    };
    if (kind === "names") Object.assign(rec.npm, { top: top.map(label), documents: docs.size, resolve_rounds: resolveRounds, files: filesOf(text) });

    if (kind === "lockfile") {
      receipt = await deps.receipt({ kind: "lockfile", lockfile: args.lockfile, npm: rec.npm, installer: node, into: rec.into });
      rec.receipt = receipt.id;
    }

    // An install by name took its receipt and drop before the approvals above.
    deps.stillLive?.();
    const admitted = new Map();
    const findings = [];
    await pool(files, async (p) => {
      const a = await deps.quarantine.admit(
        { name: p.name, version: p.version, key: p.name, kind: "npm", file: { filename: p.filename, url: p.url, sha512: p.sha512 } },
        { registry, limits: limits(p.name) },
      );
      admitted.set(p.filename, a);
      if (a.findings.length) findings.push({ name: label(p), why: a.findings.join("; ") });
    });
    const binaries = [];
    for (const e of prebuilt) {
      const a = await deps.quarantine.admit(
        { name: e.name, version: e.version, key: e.name, kind: "prebuilt", file: { filename: e.file, url: e.url, sha256: e.sha256 } },
        { registry, limits: limits(e.name) },
      );
      binaries.push(a);
      if (a.findings.length) findings.push({ name: `${label(e)} (${e.file})`, why: a.findings.join("; ") });
    }
    if (!drop) drop = startDrop(deps.dropDir(receipt.id), await admitNode(), nodeFile);
    if (findings.length) await approveOrRefuse("quarantine", findings);

    deps.stillLive?.();
    for (const a of admitted.values()) copyFileSync(a.path, join(drop.host, "t", a.file.filename));
    if (binaries.length) mkdirSync(join(drop.host, "p"), { recursive: true, mode: 0o700 });
    for (const a of binaries) copyFileSync(a.path, join(drop.host, "p", a.file.filename));
    const pinned = pinnedLockfile(text, files, (p) => p);
    rec.npm.pinned_sha256 = sha256Hex(pinned.text);
    rec.npm.pinned_changed = pinned.changed;
    writeFileSync(join(drop.host, "package-lock.json"), pinned.text, { mode: 0o600 });
    writeFileSync(join(drop.host, "delivered.json"), JSON.stringify([...new Set(files.map((p) => p.sha512))]), { mode: 0o600 });
    rec.delivered = { tarballs: admitted.size, node: nodeFile, ...(binaries.length ? { prebuilt: binaries.length } : {}) };

    const command = npmInstallCommand({
      drop: drop.guest,
      dir,
      node: nodeFile,
      scripts,
      prebuilt: prebuilt.map((e) => e.name),
      tarballs: files.length > 0,
      scratch: kind === "names",
    });
    for (let round = 0; ; round++) {
      rec.npm.rounds = round + 1;
      writeHeld(drop);
      const out = await deps.install(command);
      if (out.blocked) throw refuse("install_blocked", out.blocked);
      const installed = installedFrom(out.stdout);
      if (installed) rec.installed = installed;
      if (out.code === 0 && installed) {
        if (installed.unexpected_count) {
          rec.decision = "installed_unexpected";
          rec.reason = installed.unexpected.join(", ");
          return { ok: false, text: `[failed] npm installed what the hop did not deliver: ${rec.reason}\n`, record: rec };
        }
        rec.decision = "installed";
        const binary = prebuilt.length ? ` (with the catalog's prebuilt ${prebuilt.map((e) => e.file).join(", ")})` : "";
        const ran = scripts.length ? `; install scripts run for ${scripts.join(", ")}${binary}` : "; no install script run";
        const off = rec.npm.scripts.off.length ? ` (left off: ${rec.npm.scripts.off.join(", ")})` : "";
        const bin = posix.join(dir, NODE_DIR, "bin");
        const from = kind === "lockfile" ? `from ${args.lockfile}` : `for ${rec.npm.top.join(", ")}, as npm resolved them`;
        return {
          ok: true,
          text:
            `installed ${installed.installed} packages into ${rec.into} ${from}, with no network${ran}${off} (receipt ${receipt.id}). ` +
            `node ${node.version} and its npm are in ${bin}: run them as PATH="$PWD/${bin}:$PATH" npm test\n`,
          record: rec,
        };
      }
      const output = `${out.stdout ?? ""}\n${out.stderr ?? ""}`;
      const wanted = wantedFrom(output, registry.index);
      if (wanted.other.length) throw refuse("lockfile_not_enough", `npm asked for what the lockfile does not pin: ${wanted.other.slice(0, 3).join(", ")}`);
      const fresh = wanted.documents.filter((d) => !rec.npm.metadata.includes(d.url) && !docs.has(d.name));
      if (out.code === 0 || !fresh.length || round + 1 >= MAX_ROUNDS) {
        rec.decision = "install_failed";
        rec.reason = out.code === 0 ? "no report" : `exit ${out.code}`;
        const tail = output.trim().split("\n").slice(-5).join("\n");
        return { ok: false, text: `[failed] the install exited ${out.code}; nothing outside the sandbox changed\n${tail}\n`, record: rec };
      }
      for (const d of fresh) {
        docs.set(d.name, await takeDocument(d.name));
        rec.npm.metadata.push(d.url);
      }
    }
  } catch (e) {
    if (!(e instanceof RegistryRefusal)) {
      rec.decision = "failed";
      rec.reason = "error";
      rec.message = String(e?.message || e);
      return { ok: false, text: `[blocked] install_packages failed: ${rec.message}\n`, record: rec };
    }
    rec.decision = "refused";
    rec.reason = e.reason;
    rec.message = e.message;
    return { ok: false, text: `[blocked] install_packages refused: ${e.message}\n`, record: rec };
  } finally {
    deps.record(rec);
  }
}
