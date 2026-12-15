// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One install_packages call, end to end, in the order stack/PLANNED_ROUTES.md
// sets: the request's own refusals; the lease's registry claim (a tainted
// session's is the work's pinned lockfile, as a whole); the class of each
// name the model chose, before the index is asked about it; the consult on
// the request; the resolved set and its classes; the receipt, before
// anything is fetched; the fetch into quarantine and its checks; delivery
// into the turn lease's inbox; the install, run in the sandbox with no
// network; and the record of what was asked for, resolved, delivered and
// installed. Everything outside the hop's own rules comes in as a function.

import { RegistryRefusal, refuse } from "./refusal.js";
import { normalizeName, parseLockfile, parseRequirement } from "./requirements.js";
import { guestFrom, requestKind, resolveInstaller, resolveLockfile, resolveNames, screenNames } from "./resolve.js";

const MAX_NAMES = 50;
const REPO_PATH = /^(?!\/)(?!.*(?:^|\/)\.\.?(?:\/|$))[A-Za-z0-9._/-]{1,200}$/;
// The names sync-back refuses (sandbox-helper export.rs), so what is installed never reaches the host.
const ENVIRONMENT = /^\.venv(?:-[A-Za-z0-9._-]{1,64})?$/;
const REPORT = ".axis-tmp/gas-install-report.json";
export const INSTALLED_MARKER = "GAS-INSTALLED ";
export const FACTS_MARKER = "GAS-FACTS ";

/** Run in the sandbox once per session: the interpreter the hop resolves for. */
export const FACTS_COMMAND =
  `python3 -c 'import json, os, platform, sys; ` +
  `print("${FACTS_MARKER}" + json.dumps({"version": list(sys.version_info[:3]), "machine": platform.machine(), "libc": os.confstr("CS_GNU_LIBC_VERSION"), "release": platform.release()}))'`;

/** The sandbox's facts from FACTS_COMMAND's output, or null. The raw stream
 *  also carries the sandbox's own lines (tracing), before and after. */
export function parseFacts(stdout) {
  const line = String(stdout || "")
    .split("\n")
    .reverse()
    .find((l) => l.startsWith(FACTS_MARKER));
  if (!line) return null;
  try {
    const f = JSON.parse(line.slice(FACTS_MARKER.length));
    const libc = /(\d+)\.(\d+)/.exec(f.libc || "");
    if (!Array.isArray(f.version) || f.version.length < 2 || !f.machine || !libc) return null;
    return { version: f.version.map(Number), machine: String(f.machine), glibc: [Number(libc[1]), Number(libc[2])], release: String(f.release || "") };
  } catch {
    return null;
  }
}

const quoted = (s) => `'${String(s).replace(/'/g, "")}'`;
const specOf = (r) => `${r.name}${r.extras.length ? `[${r.extras.join(",")}]` : ""}${r.specs.map((s) => `${s.op}${s.value}`).join(",")}`;

/**
 * The install the hop runs in the sandbox, with no network: pip run from its
 * own wheel into `environment` (a venv made without pip when there is none),
 * only from the delivered folder, every file checked against its sha256, and
 * a last line naming what pip's report says it installed. A reused venv may
 * already hold a package at the same version, which pip would leave as it is
 * and leave out of its report, so every delivered package is installed again.
 */
export function installCommand({ drop, installer, environment, sdists = [] }) {
  const sources = sdists.length ? ` --no-binary ${sdists.join(",")} --no-build-isolation` : "";
  const summary =
    `python3 -c 'import json; h = lambda ai: (ai.get("hashes") or {}).get("sha256") or (ai.get("hash") or "").partition("sha256=")[2] or None; ` +
    `r = json.load(open("${REPORT}")); ` +
    `print("${INSTALLED_MARKER}" + json.dumps([{"name": i["metadata"]["name"], "version": i["metadata"]["version"], "sha256": h(i.get("download_info", {}).get("archive_info", {}))} for i in r["install"]]))'`;
  return [
    "mkdir -p .axis-tmp",
    `{ test -x ${environment}/bin/python || python3 -m venv --without-pip ${environment}; }`,
    `TMPDIR="$PWD/.axis-tmp" ${environment}/bin/python ${drop}/${installer}/pip install --no-index --find-links ${drop} ` +
      `--only-binary :all:${sources} --require-hashes --force-reinstall -r ${drop}/requirements.txt --report ${REPORT} ` +
      "--isolated --no-cache-dir --disable-pip-version-check --no-input --quiet",
    summary,
  ].join(" && ");
}

function installedFrom(stdout) {
  const line = String(stdout || "")
    .split("\n")
    .reverse()
    .find((l) => l.startsWith(INSTALLED_MARKER));
  if (!line) return null;
  try {
    const list = JSON.parse(line.slice(INSTALLED_MARKER.length));
    return Array.isArray(list) ? list : null;
  } catch {
    return null;
  }
}

const row = (p) => ({
  name: p.name,
  version: p.version,
  file: p.file.filename,
  sha256: p.file.sha256,
  class: p.class,
  why: p.why,
  required_by: p.requiredBy ?? null,
});

/** A rebuild's files, key → { version, sha256 }: every one named, versioned and hashed, or refused. */
function exactFiles(list) {
  const out = new Map();
  for (const f of Array.isArray(list) ? list : []) {
    if (typeof f?.name !== "string" || typeof f.version !== "string" || !/^[0-9a-f]{64}$/.test(f.sha256 ?? "")) {
      throw refuse("restore_unpinned", "the work's record of this install does not name each file it installed, so the rebuild installs nothing");
    }
    out.set(normalizeName(f.name), { version: f.version, sha256: f.sha256 });
  }
  if (!out.size) throw refuse("restore_unpinned", "the work's record of this install does not name the files it installed, so the rebuild installs nothing");
  return out;
}

/**
 * @param {{ packages?: string[], lockfile?: string, environment?: string }} args the model's request
 * @param {object} deps registry (the catalog's row), scope ("full" | "lockfile"), tainted, guest(),
 *   readLockfile(path), index, quarantine, consult(command), approve({ stage, items }),
 *   receipt(summary), dropDir(id), install(command), record(rec), and for a rebuild by name
 *   `exact`: [{ name, version, sha256 }], the files the work installed, each taken as it was
 * @returns {Promise<{ ok: boolean, text: string, record: object }>}
 */
export async function runRegistryHop(args, deps) {
  const { registry } = deps;
  const rec = {
    registry: registry.slot,
    scope: deps.scope,
    tainted: Boolean(deps.tainted),
    kind: null,
    environment: null,
    requested: [],
    approvals: [],
    consult: null,
    resolved: [],
    receipt: null,
    delivered: [],
    installed: [],
    installer: null,
    decision: null,
    reason: null,
  };
  const narrowed = Boolean(deps.tainted) || deps.scope === "lockfile";

  async function approveOrRefuse(stage, items) {
    if (narrowed) throw refuse("tainted_amber", `this session installs only what the work's lockfile pins, and these are not green: ${items.map((i) => `${i.name} (${i.why})`).join(", ")}`);
    if (registry.amber === "refuse") throw refuse("amber_refused", `the catalog refuses what it does not allow: ${items.map((i) => `${i.name} (${i.why})`).join(", ")}`);
    const d = await deps.approve({ stage, items });
    rec.approvals.push({ stage, items: items.length, decision: d.decision, approver: d.approver ?? null });
    if (d.decision !== "approved") throw refuse("not_approved", `the approver did not approve it (${d.decision}${d.reason ? `: ${d.reason}` : ""})`);
  }

  try {
    const kind = requestKind({ tainted: narrowed, packages: args.packages, lockfile: args.lockfile });
    rec.kind = kind;
    const environment = args.environment ?? ".venv";
    if (!ENVIRONMENT.test(environment)) throw refuse("bad_request", `the environment is .venv or .venv-<name> at the top of the workspace, not ${environment}`);
    rec.environment = environment;

    let requests = [];
    let entries = [];
    let exact = null;
    if (kind === "names") {
      if (args.packages.length > MAX_NAMES) throw refuse("bad_request", `at most ${MAX_NAMES} packages in one request`);
      requests = args.packages.map((p) => {
        try {
          return parseRequirement(p);
        } catch (e) {
          throw refuse("bad_request", e.message);
        }
      });
      rec.requested = requests.map(specOf);
      if (deps.exact !== undefined) exact = exactFiles(deps.exact);
    } else {
      if (!REPO_PATH.test(args.lockfile)) throw refuse("bad_request", `the lockfile is a path in the repository: ${args.lockfile}`);
      const text = await deps.readLockfile(args.lockfile);
      try {
        entries = parseLockfile(text);
      } catch (e) {
        throw refuse("bad_lockfile", `${args.lockfile} at the work's pinned commit: ${e.message}`);
      }
      rec.requested = entries.map((e) => `${e.name}==${e.version}`);
    }

    const approvedNames = new Set();
    if (kind === "names") {
      const amber = screenNames(requests, { registry }).filter((s) => s.class !== "green");
      if (amber.length) {
        await approveOrRefuse("names", amber);
        for (const a of amber) approvedNames.add(a.key);
      }
    }

    const consultCommand = `pip install ${(kind === "names" ? requests.map(specOf) : rec.requested).map(quoted).join(" ")}`;
    const verdict = await deps.consult(consultCommand);
    rec.consult = verdict;
    if (verdict.verdict === "refuse") throw refuse("consult_refused", `the policy authority refused it${verdict.reason ? `: ${verdict.reason}` : ""}`);
    if (verdict.verdict === "hold") await approveOrRefuse("consult", rec.requested.map((name) => ({ name, why: verdict.reason || "held by the policy authority" })));

    const facts = await deps.guest();
    if (!facts) throw refuse("guest_unknown", "the sandbox did not say which Python it runs");
    const guest = guestFrom(facts);
    const index = deps.index;
    // Only the index's published metadata: no file is fetched before the receipt.
    const resolved =
      kind === "names"
        ? await resolveNames(requests, { registry, guest, index, exact, metadataOf: (file) => index.metadata(file) })
        : await resolveLockfile(entries, { registry, guest, index });
    const installer = await resolveInstaller({ registry, guest, index });
    rec.resolved = resolved.map(row);
    rec.installer = row(installer);
    const amber = resolved.filter((p) => p.class !== "green" && !approvedNames.has(p.key));
    if (amber.length) await approveOrRefuse("resolved", resolved.map((p) => ({ ...row(p), name: `${p.name}==${p.version}` })));

    const receipt = await deps.receipt({ kind, resolved: rec.resolved, installer: rec.installer, environment });
    rec.receipt = receipt.id;

    const admitted = [];
    const findings = [];
    for (const p of resolved) {
      const a = await deps.quarantine.admit(p, { registry });
      admitted.push(a);
      if (a.findings.length) findings.push({ name: `${p.name}==${p.version}`, why: a.findings.join("; ") });
    }
    const pip = await deps.quarantine.admit(installer, { registry });
    if (pip.findings.length) throw refuse("installer_held", `the catalog's installer did not pass the quarantine: ${pip.findings.join("; ")}`);
    if (findings.length) await approveOrRefuse("quarantine", findings);

    const drop = deps.dropDir(receipt.id);
    rec.delivered = deps.quarantine.deliver(admitted, pip, drop.host);

    const sdists = admitted.filter((p) => p.kind === "sdist").map((p) => p.key);
    const out = await deps.install(installCommand({ drop: drop.guest, installer: pip.file.filename, environment, sdists }));
    if (out.blocked) throw refuse("install_blocked", out.blocked);
    const installed = installedFrom(out.stdout) ?? [];
    rec.installed = installed;
    if (out.code !== 0) {
      rec.decision = "install_failed";
      rec.reason = `exit ${out.code}`;
      const tail = String(out.stderr || out.stdout || "").trim().split("\n").slice(-5).join("\n");
      return { ok: false, text: `[failed] the install exited ${out.code}; nothing outside the sandbox changed\n${tail}\n`, record: rec };
    }
    const delivered = new Set(rec.delivered.map((d) => `${normalizeName(d.name)} ${d.sha256}`));
    const unexpected = installed.filter((i) => !delivered.has(`${normalizeName(i.name)} ${i.sha256}`));
    if (unexpected.length) {
      rec.decision = "installed_unexpected";
      rec.reason = unexpected.map((i) => `${i.name}==${i.version}`).join(", ");
      return { ok: false, text: `[failed] pip reports installing what the hop did not deliver: ${rec.reason}\n`, record: rec };
    }
    const reported = new Set(installed.map((i) => `${normalizeName(i.name)} ${i.sha256}`));
    const missing = rec.delivered.filter((d) => !reported.has(`${normalizeName(d.name)} ${d.sha256}`));
    if (missing.length) {
      rec.decision = "installed_incomplete";
      rec.reason = missing.map((d) => `${d.name}==${d.version}`).join(", ");
      return { ok: false, text: `[failed] pip's report does not show it installed what the hop delivered: ${rec.reason}\n`, record: rec };
    }
    rec.decision = "installed";
    const list = installed.map((i) => `${i.name}==${i.version}`).join(", ");
    return { ok: true, text: `installed into ${environment}, with no network: ${list} (receipt ${receipt.id})\n`, record: rec };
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
