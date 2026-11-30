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
// allow; the receipt, before any tarball is fetched; the fetch into quarantine,
// each tarball checked against its sha512 and Node against its sha256;
// delivery into the turn lease's inbox with the pinned copy of the lockfile;
// the install; and the record. npm ci may stop on a metadata document it reads
// to check peer ranges: the host fetches it from the index and the install
// runs again, at most MAX_ROUNDS times. A tarball it stops on is a refusal.

import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";

import { documentUrl, parseNpmLockfile, pinnedLockfile, planNpmLockfile, tarballUrl, wantedFrom } from "./npm_lockfile.js";
import { limitsFor } from "./quarantine.js";
import { RegistryRefusal, refuse } from "./refusal.js";

const REPO_PATH = /^(?!\/)(?!.*(?:^|\/)\.\.?(?:\/|$))[A-Za-z0-9._/-]{1,200}$/;
const SANDBOX_SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "npm_sandbox.cjs");
const UNPACK_SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "npm_unpack.py");
const MAX_ROUNDS = 3;
const POOL = 8;
export const INSTALLED_MARKER = "GAS-INSTALLED ";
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

/**
 * The install, run in the sandbox from the workspace's top with no network:
 * the pinned Node unpacked; the delivered tarballs and metadata documents put
 * in a cache of this call's own; the pinned copy of the lockfile in place of
 * the workspace's for npm ci (offline, no install script, no shell for one),
 * and the workspace's put back whatever npm ci did; the report of what it
 * installed; the install scripts the catalog or the approver allows; and the
 * Node kept in NODE_DIR.
 */
export function npmInstallCommand({ drop, dir, node, scripts = [], tarballs = true }) {
  const D = quoted(drop);
  const L = quoted(posix.join(dir, "package-lock.json"));
  const T = ".axis-tmp/gas-npm";
  const env =
    `export PATH="$PWD/${T}/node/bin:$PATH" TMPDIR="$PWD/.axis-tmp" npm_config_cache="$PWD/${T}/cache" ` +
    `npm_config_userconfig="$PWD/${T}/user.npmrc" npm_config_globalconfig="$PWD/${T}/global.npmrc" npm_config_offline=true npm_config_audit=false ` +
    "npm_config_fund=false npm_config_update_notifier=false npm_config_ignore_scripts=true npm_config_script_shell=/bin/false";
  const rebuild = scripts.length
    ? [`(cd ${quoted(dir)} && npm_config_ignore_scripts=false npm_config_script_shell=/bin/sh npm rebuild ${scripts.map(quoted).join(" ")} --loglevel=warn)`]
    : [];
  return [
    "mkdir -p .axis-tmp",
    `rm -rf ${T}`,
    `mkdir -p ${T}/node`,
    // npm refuses one file as both its user and its global config.
    `: > ${T}/user.npmrc && : > ${T}/global.npmrc`,
    `python3 ${D}/npm_unpack.py ${D}/${quoted(node)} ${T}/node`,
    env,
    ...(tarballs ? [`npm cache add ${D}/t/*.tgz --loglevel=error >/dev/null`] : []),
    `node ${D}/npm_sandbox.cjs seed ${D}`,
    `{ if [ -e ${L} ]; then cp ${L} ${T}/lock.before; fi; }`,
    `cp ${D}/package-lock.json ${L}`,
    `{ (cd ${quoted(dir)} && npm ci --loglevel=warn); s=$?; if [ -e ${T}/lock.before ]; then cp ${T}/lock.before ${L}; else rm -f ${L}; fi; test $s -eq 0; }`,
    `node ${D}/npm_sandbox.cjs report ${D} ${quoted(dir)}`,
    ...rebuild,
    `mkdir -p ${quoted(posix.join(dir, "node_modules"))}`,
    `rm -rf ${quoted(posix.join(dir, NODE_DIR))}`,
    `mv ${T}/node ${quoted(posix.join(dir, NODE_DIR))}`,
  ].join(" && ");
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

  try {
    if (Array.isArray(args.packages) && args.packages.length) {
      throw refuse("bad_request", "the catalog's npm row installs a work's package-lock.json, not packages by name: ask for the lockfile");
    }
    if (typeof args.lockfile !== "string" || !REPO_PATH.test(args.lockfile) || posix.basename(args.lockfile) !== "package-lock.json") {
      throw refuse("bad_request", `the lockfile is a package-lock.json in the repository, not ${args.lockfile ?? "nothing"}`);
    }
    if (args.environment != null) throw refuse("bad_request", "an npm install goes to node_modules beside its package-lock.json; it takes no environment");
    const dir = posix.dirname(args.lockfile);
    rec.into = posix.join(dir, "node_modules");
    rec.requested = [args.lockfile];

    const text = await deps.readLockfile(args.lockfile);
    let parsed;
    try {
      parsed = parseNpmLockfile(text);
    } catch (e) {
      throw refuse("bad_lockfile", `${args.lockfile} at the work's pinned commit: ${e.message}`);
    }

    const verdict = await deps.consult(`npm ci --ignore-scripts # ${quoted(args.lockfile)}`);
    rec.consult = verdict;
    if (verdict.verdict === "refuse") throw refuse("consult_refused", `the policy authority refused it${verdict.reason ? `: ${verdict.reason}` : ""}`);
    if (verdict.verdict === "hold") await approveOrRefuse("consult", [{ name: args.lockfile, why: verdict.reason || "held by the policy authority" }]);

    const platform = platformFrom(await deps.guest());
    if (!platform) throw refuse("guest_unknown", "the sandbox did not say which platform it runs");
    const nodeSha = registry.installer.sha256[platform.node];
    if (!nodeSha) throw refuse("installer_platform", `the catalog pins no node ${registry.installer.version} for ${platform.node}`);

    const plan = planNpmLockfile(parsed, { registry, platform });
    for (const p of plan.packages) {
      if (p.source === "git") throw refuse("lockfile_git", `${label(p)} comes from git (${p.url}); the hop does not take git dependencies yet`);
      if (p.pin === "approval") throw refuse("lockfile_url_unpinned", `${label(p)} is a tarball by URL with no sha512 in the work's lockfile`);
    }
    const byIndex = plan.packages.filter((p) => p.pin === "index");
    if (byIndex.length && narrowed) {
      throw refuse("tainted_index_pin", `this session installs only what the work's lockfile pins, and it pins no sha512 for ${byIndex.slice(0, 5).map(label).join(", ")}${byIndex.length > 5 ? ", ..." : ""}`);
    }
    const amber = plan.packages.filter((p) => p.class !== "green");
    if (amber.length) await approveOrRefuse("resolved", amber.map((p) => ({ name: label(p), class: p.class, why: p.why })));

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

    const nodeFile = `node-v${registry.installer.version}-${platform.node}.tar.gz`;
    const node = { name: "node", version: registry.installer.version, filename: nodeFile, sha256: nodeSha };
    rec.installer = node;
    rec.npm = {
      packages: files.length,
      skipped: plan.skipped.length,
      pinned_by_lockfile: files.filter((p) => p.pin === "lockfile").length,
      pinned_by_index: byIndex.map(label),
      amber: amber.map(label),
      scripts: { allowed, approved: approvedScripts, off: askedNames.filter((n) => !approvedScripts.includes(n)) },
      lockfile_sha256: sha256Hex(text),
      pinned_sha256: null,
      metadata: [],
      rounds: 0,
    };

    const receipt = await deps.receipt({ kind: "lockfile", lockfile: args.lockfile, npm: rec.npm, installer: node, into: rec.into });
    rec.receipt = receipt.id;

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
    const nodeUrl = `https://nodejs.org/dist/v${node.version}/${nodeFile}`;
    const nodeIn = await deps.quarantine.admit(
      { name: "node", version: node.version, key: "node", kind: "node", file: { filename: nodeFile, url: nodeUrl, sha256: nodeSha } },
      { registry, limits: { max_bytes: Math.max(registry.limits.max_bytes, 128 * 1024 * 1024), timeout_ms: Math.max(registry.limits.timeout_ms, 300_000) } },
    );
    if (nodeIn.findings.length) throw refuse("installer_held", `the catalog's node did not pass the quarantine: ${nodeIn.findings.join("; ")}`);
    if (findings.length) await approveOrRefuse("quarantine", findings);

    const drop = deps.dropDir(receipt.id);
    mkdirSync(join(drop.host, "t"), { recursive: true, mode: 0o700 });
    mkdirSync(join(drop.host, "metadata"), { recursive: true, mode: 0o700 });
    for (const a of admitted.values()) copyFileSync(a.path, join(drop.host, "t", a.file.filename));
    copyFileSync(nodeIn.path, join(drop.host, nodeFile));
    copyFileSync(SANDBOX_SCRIPT, join(drop.host, "npm_sandbox.cjs"));
    copyFileSync(UNPACK_SCRIPT, join(drop.host, "npm_unpack.py"));
    const pinned = pinnedLockfile(text, files, (p) => p);
    rec.npm.pinned_sha256 = sha256Hex(pinned.text);
    rec.npm.pinned_changed = pinned.changed;
    writeFileSync(join(drop.host, "package-lock.json"), pinned.text, { mode: 0o600 });
    writeFileSync(join(drop.host, "delivered.json"), JSON.stringify([...new Set(files.map((p) => p.sha512))]), { mode: 0o600 });
    rec.delivered = { tarballs: admitted.size, node: nodeFile };
    const documents = [];
    const writeDocuments = () => writeFileSync(join(drop.host, "metadata.json"), JSON.stringify(documents), { mode: 0o600 });
    writeDocuments();

    const command = npmInstallCommand({ drop: drop.guest, dir, node: nodeFile, scripts, tarballs: files.length > 0 });
    for (let round = 0; ; round++) {
      rec.npm.rounds = round + 1;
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
        const ran = scripts.length ? `; install scripts run for ${scripts.join(", ")}` : "; no install script run";
        const off = rec.npm.scripts.off.length ? ` (left off: ${rec.npm.scripts.off.join(", ")})` : "";
        const bin = posix.join(dir, NODE_DIR, "bin");
        return {
          ok: true,
          text:
            `installed ${installed.installed} packages into ${rec.into} from ${args.lockfile}, with no network${ran}${off} (receipt ${receipt.id}). ` +
            `node ${node.version} and its npm are in ${bin}: run them as PATH="$PWD/${bin}:$PATH" npm test\n`,
          record: rec,
        };
      }
      const output = `${out.stdout ?? ""}\n${out.stderr ?? ""}`;
      const wanted = wantedFrom(output, registry.index);
      if (wanted.other.length) throw refuse("lockfile_not_enough", `npm asked for what the lockfile does not pin: ${wanted.other.slice(0, 3).join(", ")}`);
      const fresh = wanted.documents.filter((d) => !rec.npm.metadata.includes(d.url));
      if (out.code === 0 || !fresh.length || round + 1 >= MAX_ROUNDS) {
        rec.decision = "install_failed";
        rec.reason = out.code === 0 ? "no report" : `exit ${out.code}`;
        const tail = output.trim().split("\n").slice(-5).join("\n");
        return { ok: false, text: `[failed] the install exited ${out.code}; nothing outside the sandbox changed\n${tail}\n`, record: rec };
      }
      for (const d of fresh) {
        for (const f of FORMS) {
          const body = await fetchDocument(d.url, d.name, f.accept);
          const file = `${sha256Hex(`${d.url} ${f.form}`).slice(0, 32)}.json`;
          writeFileSync(join(drop.host, "metadata", file), body, { mode: 0o600 });
          documents.push({ url: d.url, accept: f.accept, type: f.type, file });
        }
        rec.npm.metadata.push(d.url);
      }
      writeDocuments();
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
