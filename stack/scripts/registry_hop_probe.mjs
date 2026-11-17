#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A probe for the registry hop, before any of the hop is built: does this host
// reach the registry the hop will fetch from, and does the session microVM
// install wheels with no network, with pip run from its own wheel? Nothing
// here is the hop. The host side picks wheels with a little tag matching and
// checks their hashes; the VM side runs the commands the hop will run, under
// the policy the install's lease will have.
//
//   SANDBOX_SOCKET   the session-sandbox helper's control socket
//   AXIS_POLICY      the ExecuteLocal envelope policy
//   PROBE_INDEX      the index (https://pypi.org/simple/)
//   PROBE_PACKAGES   what to install (requests); dependencies come from the
//                    packages' own metadata
//   PROBE_IMPORT     the module the install must make importable (requests)
//   PROBE_PIP        the pip release to install with (the newest)
//   PROBE_HOST_ONLY  1: the registry side only, for a guest with Python 3.12
//                    on x86_64 and glibc 2.39 (the guest image's)
//
// Usage: node scripts/registry_hop_probe.mjs <out dir>
// Writes <out>/probe.json, prints PASS, FAIL and NOTE lines, and exits 1 on a FAIL.

import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const INDEX = (process.env.PROBE_INDEX || "https://pypi.org/simple/").replace(/\/*$/, "/");
const PACKAGES = (process.env.PROBE_PACKAGES || "requests").split(/[\s,]+/).filter(Boolean);
const IMPORT = (process.env.PROBE_IMPORT || "requests").trim();
const PIP = (process.env.PROBE_PIP || "").trim();
const HOST_ONLY = process.env.PROBE_HOST_ONLY === "1";
const JSON_TYPE = "application/vnd.pypi.simple.v1+json";
const MAX_ARTIFACT = 64 * 1024 * 1024;
const MAX_PAGE = 16 * 1024 * 1024;
const TIMEOUT_MS = 60_000;
const MAX_DEPTH = 4;
const ASSUMED_GUEST = { version: [3, 12, 3], machine: "x86_64", glibc: [2, 39] };
const LEASE = { lease_id: "L201", campaign_id: "registry-hop-probe", lease_epoch: 1 };
const DROP = "inbox/registry/probe";
const OPS = ["===", "~=", "==", "!=", "<=", ">=", "<", ">"];
const LEGACY_MANYLINUX = { manylinux1: [2, 5], manylinux2010: [2, 12], manylinux2014: [2, 17] };

const results = [];
const hosts = new Set();
let fetchVia = globalThis.fetch;

function record(kind, name, detail = "") {
  results.push({ kind, name, detail });
  console.log(`  ${kind}  ${name}${detail ? `: ${detail}` : ""}`);
}
const pass = (name, detail) => record("PASS", name, detail);
const fail = (name, detail) => record("FAIL", name, detail);
const note = (name, detail) => record("NOTE", name, detail);
function check(ok, name, detail) {
  (ok ? pass : fail)(name, detail);
  return ok;
}

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const normalize = (name) => name.toLowerCase().replace(/[-_.]+/g, "-");

async function get(url, { accept = null, max = MAX_ARTIFACT } = {}) {
  const u = new URL(url);
  if (u.protocol !== "https:") throw new Error(`not HTTPS: ${u.origin}`);
  hosts.add(u.host);
  const res = await fetchVia(url, {
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: accept ? { accept } : {},
  });
  if (res.status >= 300 && res.status < 400) {
    throw new Error(`redirect ${res.status} from ${u.host} to ${res.headers.get("location")}`);
  }
  if (res.status !== 200) throw new Error(`HTTP ${res.status} from ${u.host}${u.pathname}`);
  const chunks = [];
  let size = 0;
  for await (const chunk of res.body) {
    size += chunk.length;
    if (size > max) throw new Error(`more than ${max} bytes from ${u.host}${u.pathname}`);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/** Direct first; through HTTPS_PROXY only if direct fails and one is set. */
async function reachIndex() {
  try {
    await get(`${INDEX}pip/`, { accept: JSON_TYPE, max: MAX_PAGE });
    return "direct";
  } catch (direct) {
    const proxy = process.env.HTTPS_PROXY || process.env.https_proxy || "";
    const why = direct.cause?.code || direct.message;
    if (!proxy) throw new Error(`${why}, and no proxy is set`);
    const undici = await import("undici").catch(() => null);
    if (!undici?.ProxyAgent || !undici?.fetch) throw new Error(`${why}; a proxy is set, but undici is not installed to try it`);
    const dispatcher = new undici.ProxyAgent(proxy);
    fetchVia = (url, opts) => undici.fetch(url, { ...opts, dispatcher });
    await get(`${INDEX}pip/`, { accept: JSON_TYPE, max: MAX_PAGE });
    return `only through the proxy at ${new URL(proxy).host} (direct: ${why})`;
  }
}

function parseVersion(text) {
  const m = /^v?(\d+(?:\.\d+)*)(?:[.-]?post(\d+))?$/i.exec(String(text).trim());
  return m ? { release: m[1].split(".").map(Number), post: m[2] ? Number(m[2]) : -1 } : null;
}

function compare(a, b) {
  const n = Math.max(a.release.length, b.release.length);
  for (let i = 0; i < n; i++) {
    const d = (a.release[i] ?? 0) - (b.release[i] ?? 0);
    if (d) return Math.sign(d);
  }
  return Math.sign(a.post - b.post);
}

function parseSpecs(text) {
  const specs = [];
  for (const part of String(text || "").split(",").map((s) => s.trim()).filter(Boolean)) {
    const op = OPS.find((o) => part.startsWith(o));
    if (!op) throw new Error(`not a version specifier: ${part}`);
    specs.push({ op, value: part.slice(op.length).trim() });
  }
  return specs;
}

function matches(version, { op, value }) {
  const v = parseVersion(version);
  if (!v) return false;
  if (value.endsWith(".*")) {
    const prefix = value.slice(0, -2).split(".").map(Number);
    const same = prefix.every((p, i) => (v.release[i] ?? 0) === p);
    return op === "==" ? same : op === "!=" ? !same : false;
  }
  const w = parseVersion(value);
  if (!w) return false;
  const c = compare(v, w);
  switch (op) {
    case "===":
    case "==":
      return c === 0;
    case "!=":
      return c !== 0;
    case ">=":
      return c >= 0;
    case "<=":
      return c <= 0;
    case ">":
      return c > 0;
    case "<":
      return c < 0;
    case "~=":
      return c >= 0 && w.release.slice(0, Math.max(1, w.release.length - 1)).every((p, i) => (v.release[i] ?? 0) === p);
    default:
      return false;
  }
}

const specText = (specs) => specs.map((s) => `${s.op}${s.value}`).join(",");

function parseRequirement(line) {
  const [req, marker = ""] = line.split(";").map((s) => s.trim());
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*\(?([^)]*)\)?$/.exec(req);
  if (!m) return null;
  return { name: m[1], specs: parseSpecs(m[3]), marker };
}

/** "yes", "no", or "unknown" for a marker this probe does not evaluate. */
function markerApplies(marker, vm) {
  if (!marker) return "yes";
  if (/\bextra\b/.test(marker)) return "no";
  for (const part of marker.split(/\band\b/).map((s) => s.replace(/[()]/g, "").trim())) {
    const m = /^python_(full_)?version\s*(===|==|!=|<=|>=|<|>|~=)\s*["']([^"']+)["']$/.exec(part);
    if (!m) return "unknown";
    const have = m[1] ? vm.version.join(".") : vm.version.slice(0, 2).join(".");
    if (!matches(have, { op: m[2], value: m[3] })) return "no";
  }
  return "yes";
}

function wheelTags(filename) {
  const m = /^(.+?)-([^-]+)(?:-\d[^-]*)?-([^-]+)-([^-]+)-([^-]+)\.whl$/.exec(filename);
  return m ? { version: m[2], py: m[3].split("."), abi: m[4].split("."), plat: m[5].split(".") } : null;
}

function platScore(plat, vm) {
  if (plat === "any") return 1;
  let glibc;
  let arch;
  const modern = /^manylinux_(\d+)_(\d+)_(.+)$/.exec(plat);
  if (modern) {
    glibc = [Number(modern[1]), Number(modern[2])];
    arch = modern[3];
  } else {
    const legacy = /^(manylinux1|manylinux2010|manylinux2014)_(.+)$/.exec(plat);
    if (!legacy) return 0;
    glibc = LEGACY_MANYLINUX[legacy[1]];
    arch = legacy[2];
  }
  if (arch !== vm.machine) return 0;
  return glibc[0] < vm.glibc[0] || (glibc[0] === vm.glibc[0] && glibc[1] <= vm.glibc[1]) ? 2 : 0;
}

/** 0 when the wheel cannot install on the guest; higher is more specific. */
function score(tags, vm) {
  const [major, minor] = vm.version;
  const cp = `cp${major}${minor}`;
  let best = 0;
  for (const py of tags.py) {
    for (const abi of tags.abi) {
      let a = 0;
      if (py === cp && abi === cp) a = 3;
      else if (abi === "abi3" && /^cp3\d+$/.test(py) && Number(py.slice(3)) <= minor) a = 2;
      else if (abi === "none" && [cp, `py${major}`, `py${major}${minor}`].includes(py)) a = 1;
      if (!a) continue;
      for (const plat of tags.plat) {
        const p = platScore(plat, vm);
        if (p) best = Math.max(best, a * 10 + p);
      }
    }
  }
  return best;
}

async function project(name) {
  const page = JSON.parse((await get(`${INDEX}${normalize(name)}/`, { accept: JSON_TYPE, max: MAX_PAGE })).toString("utf8"));
  if (!Array.isArray(page.files)) throw new Error(`the index lists no files for ${name}`);
  return page.files;
}

/** The newest final release with a wheel for the guest, under `specs`. */
async function pick(name, specs, vm) {
  let chosen = null;
  for (const file of await project(name)) {
    if (!file.filename?.endsWith(".whl") || file.yanked || !file.hashes?.sha256) continue;
    const tags = wheelTags(file.filename);
    const v = tags && parseVersion(tags.version);
    if (!v || !specs.every((s) => matches(tags.version, s))) continue;
    if (file["requires-python"]) {
      let ok = false;
      try {
        ok = parseSpecs(file["requires-python"]).every((s) => matches(vm.version.join("."), s));
      } catch {
        ok = false;
      }
      if (!ok) continue;
    }
    const s = score(tags, vm);
    if (!s) continue;
    const c = chosen ? compare(v, chosen.v) : 1;
    if (c > 0 || (c === 0 && s > chosen.score)) chosen = { name, file, tags, v, score: s };
  }
  return chosen;
}

/** The wheel's Requires-Dist from its published metadata file, if it has one. */
async function requiresDist(chosen) {
  const meta = chosen.file["core-metadata"] ?? chosen.file["dist-info-metadata"];
  if (!meta) return null;
  const body = await get(`${chosen.file.url}.metadata`, { max: MAX_PAGE });
  if (meta.sha256 && sha256(body) !== meta.sha256) throw new Error(`metadata hash mismatch for ${chosen.file.filename}`);
  const headers = body.toString("utf8").split(/\r?\n\r?\n/, 1)[0];
  return headers
    .split(/\r?\n/)
    .filter((l) => /^Requires-Dist:/i.test(l))
    .map((l) => l.replace(/^Requires-Dist:\s*/i, "").trim());
}

async function resolveSet(roots, vm) {
  const chosen = new Map();
  const withMetadata = [];
  const withoutMetadata = [];
  const queue = roots.map((r) => ({ ...r, by: null, depth: 0 }));
  while (queue.length) {
    const req = queue.shift();
    const key = normalize(req.name);
    const have = chosen.get(key);
    if (have) {
      if (!req.specs.every((s) => matches(have.tags.version, s))) {
        throw new Error(`${req.name}${specText(req.specs)} (from ${req.by}) conflicts with ${have.tags.version}`);
      }
      continue;
    }
    const c = await pick(req.name, req.specs, vm);
    if (!c) throw new Error(`no wheel of ${req.name}${specText(req.specs)} fits the guest`);
    c.requiredBy = req.by;
    chosen.set(key, c);
    const requires = await requiresDist(c);
    if (requires === null) {
      withoutMetadata.push(c.file.filename);
      continue;
    }
    withMetadata.push(c.file.filename);
    if (req.depth >= MAX_DEPTH) continue;
    for (const line of requires) {
      const r = parseRequirement(line);
      if (!r) {
        note(`a requirement of ${c.name} this probe cannot read`, line);
        continue;
      }
      const applies = markerApplies(r.marker, vm);
      if (applies === "no") continue;
      if (applies === "unknown") note(`a marker this probe does not evaluate, kept (${c.name})`, line);
      queue.push({ name: r.name, specs: r.specs, by: `${c.name}==${c.tags.version}`, depth: req.depth + 1 });
    }
  }
  return { chosen, withMetadata, withoutMetadata };
}

async function deliver(packages, installer, dropDir) {
  rmSync(dropDir, { recursive: true, force: true });
  mkdirSync(dropDir, { recursive: true });
  const lines = [];
  let bytes = 0;
  for (const c of [...packages, installer]) {
    const body = await get(c.file.url);
    const got = sha256(body);
    if (got !== c.file.hashes.sha256) throw new Error(`${c.file.filename}: sha256 ${got} is not the index's ${c.file.hashes.sha256}`);
    writeFileSync(join(dropDir, c.file.filename), body);
    c.sha256 = got;
    bytes += body.length;
    if (c !== installer) lines.push(`${c.name}==${c.tags.version} --hash=sha256:${got}`);
  }
  writeFileSync(join(dropDir, "requirements.txt"), `${lines.join("\n")}\n`);
  return bytes;
}

function countFiles(dir) {
  let n = 0;
  for (const name of readdirSync(dir)) {
    const st = lstatSync(join(dir, name));
    if (st.isDirectory()) n += countFiles(join(dir, name));
    else if (st.isFile()) n += 1;
  }
  return n;
}

const lastLine = (text) => String(text || "").trim().split("\n").filter(Boolean).pop() || "";
const tail = (r) => String(r.stderr || r.stdout || "").trim().split("\n").slice(-3).join(" | ").slice(0, 400);

function finish(out, report) {
  report.hosts = [...hosts];
  report.results = results;
  writeFileSync(join(out, "probe.json"), `${JSON.stringify(report, null, 2)}\n`);
  const failed = results.filter((r) => r.kind === "FAIL").length;
  console.log(failed ? `\n${failed} check(s) failed` : "\nall checks passed");
  process.exitCode = failed ? 1 : 0;
}

async function main() {
  const out = resolve(process.argv[2] || "artifacts/registry-hop-probe");
  mkdirSync(out, { recursive: true });
  const report = { index: INDEX, packages: PACKAGES, host_only: HOST_ONLY };

  console.log("== the registry, from this host");
  try {
    report.via = await reachIndex();
    pass("the index answers in JSON", `${INDEX}, ${report.via}`);
  } catch (e) {
    fail("the index answers in JSON", `${INDEX}: ${e.message}`);
    return finish(out, report);
  }

  let vm = ASSUMED_GUEST;
  let executor = null;
  let ws;
  const exec = (command, timeoutMs = 180_000) =>
    executor.exec({ command, workspace: ws, lease: LEASE, policyPath: process.env.AXIS_POLICY, timeoutMs, env: {} });
  if (HOST_ONLY) {
    ws = join(out, "host-only");
    note("the guest", "assumed: Python 3.12.3 on x86_64, glibc 2.39 (PROBE_HOST_ONLY=1)");
  } else {
    if (!process.env.SANDBOX_SOCKET || !process.env.AXIS_POLICY) {
      fail("the session microVM", "set SANDBOX_SOCKET and AXIS_POLICY, or PROBE_HOST_ONLY=1");
      return finish(out, report);
    }
    const { SessionSandboxExecutor } = await import("../gateway/tool_plane/session_sandbox.js");
    const { ensureLeaseWorkspace } = await import("../shared/state_namespace.js");
    const stateRoot = join(out, "state");
    executor = new SessionSandboxExecutor({
      socketPath: process.env.SANDBOX_SOCKET,
      sessionId: `registry-hop-probe-${process.pid}`,
      stateRoot,
      requireAssurance: "high",
    });
    ws = ensureLeaseWorkspace(stateRoot, LEASE.lease_id);
    console.log("== the session microVM's interpreter");
    const facts = await exec(
      `python3 -c 'import json, os, platform, sys, sysconfig; print(json.dumps({"version": list(sys.version_info[:3]), "machine": platform.machine(), "libc": os.confstr("CS_GNU_LIBC_VERSION"), "platform": sysconfig.get_platform(), "externally_managed": os.path.exists(os.path.join(sysconfig.get_path("stdlib"), "EXTERNALLY-MANAGED"))}))'`,
    );
    let guest = null;
    try {
      guest = JSON.parse(lastLine(facts.stdout));
    } catch {
      guest = null;
    }
    const libc = /(\d+)\.(\d+)/.exec(guest?.libc || "");
    if (!check(facts.code === 0 && guest && libc, "the guest's python3 answers", guest ? JSON.stringify(guest) : tail(facts))) {
      await executor.close().catch(() => {});
      return finish(out, report);
    }
    vm = { version: guest.version, machine: guest.machine, glibc: [Number(libc[1]), Number(libc[2])] };
    report.guest = guest;
  }

  console.log("== resolve, fetch and check on the host");
  let resolved;
  let installer;
  try {
    const roots = PACKAGES.map((p) => parseRequirement(p));
    if (roots.some((r) => !r)) throw new Error(`PROBE_PACKAGES has a name this probe cannot read: ${PACKAGES.join(" ")}`);
    resolved = await resolveSet(roots, vm);
    installer = await pick("pip", PIP ? [{ op: "==", value: PIP }] : [], vm);
    if (!installer) throw new Error(`no pip${PIP ? `==${PIP}` : ""} wheel fits the guest`);
  } catch (e) {
    fail("resolved for the guest", e.message);
    if (executor) await executor.close().catch(() => {});
    return finish(out, report);
  }
  const packages = [...resolved.chosen.values()];
  pass(
    "resolved for the guest",
    packages.map((c) => `${c.name}==${c.tags.version}${c.requiredBy ? ` (for ${c.requiredBy})` : ""}`).join(", "),
  );
  check(
    resolved.withoutMetadata.length === 0,
    "every wheel has a published metadata file",
    resolved.withoutMetadata.length ? `missing for ${resolved.withoutMetadata.join(", ")}` : `${resolved.withMetadata.length} of ${packages.length}`,
  );
  pass("the installer", `${installer.file.filename}, sha256 ${installer.file.hashes.sha256}`);
  const dropDir = join(ws, DROP);
  try {
    const bytes = await deliver(packages, installer, dropDir);
    pass("fetched and hash-checked", `${packages.length + 1} wheels, ${bytes} bytes, from ${[...hosts].join(", ")}`);
  } catch (e) {
    fail("fetched and hash-checked", e.message);
    if (executor) await executor.close().catch(() => {});
    return finish(out, report);
  }
  report.resolved = packages.map((c) => ({ name: c.name, version: c.tags.version, file: c.file.filename, sha256: c.sha256, required_by: c.requiredBy }));
  report.installer = { name: "pip", version: installer.tags.version, file: installer.file.filename, sha256: installer.sha256 };
  if (HOST_ONLY) return finish(out, report);

  console.log("== install in the session microVM, with no network");
  const pip = `TMPDIR="$PWD/.axis-tmp" .venv/bin/python ${DROP}/${installer.file.filename}/pip`;
  const quiet = "--isolated --no-cache-dir --disable-pip-version-check --no-input --quiet";
  await exec("mkdir -p .axis-tmp");
  const venv = await exec("python3 -m venv --without-pip .venv && .venv/bin/python -c 'import sys; print(sys.prefix)'");
  const venvOk = check(venv.code === 0, "a venv without pip", venv.code === 0 ? lastLine(venv.stdout) : tail(venv));
  if (venvOk) {
    const version = await exec(`${pip} --version`);
    check(version.code === 0 && /^pip /.test(lastLine(version.stdout)), "pip runs from its own wheel", version.code === 0 ? lastLine(version.stdout) : tail(version));
    const started = Date.now();
    const install = await exec(
      `${pip} install --no-index --find-links ${DROP} --only-binary :all: --require-hashes -r ${DROP}/requirements.txt --report .probe-report.json ${quiet}`,
    );
    check(install.code === 0, "the offline install, every wheel hash-checked", install.code === 0 ? `${Date.now() - started} ms` : tail(install));
    if (install.code === 0) {
      const reportCmd =
        `python3 -c 'import json; h = lambda ai: (ai.get("hashes") or {}).get("sha256") or (ai.get("hash") or "").partition("sha256=")[2] or None; ` +
        `r = json.load(open(".probe-report.json")); print(json.dumps([{"name": i["metadata"]["name"], "version": i["metadata"]["version"], "sha256": h(i.get("download_info", {}).get("archive_info", {}))} for i in r["install"]]))'`;
      const installedRun = await exec(reportCmd);
      let installed = [];
      try {
        installed = JSON.parse(lastLine(installedRun.stdout));
      } catch {
        installed = [];
      }
      report.installed = installed;
      const want = new Set(packages.map((c) => `${normalize(c.name)} ${c.sha256}`));
      const got = new Set(installed.map((i) => `${normalize(i.name)} ${i.sha256}`));
      const same = want.size === got.size && [...want].every((k) => got.has(k));
      check(same, "pip's report names exactly the delivered wheels", installed.map((i) => `${i.name}==${i.version}`).join(", ") || tail(installedRun));
      const imported = await exec(`.venv/bin/python -c 'import ${IMPORT}; print(getattr(${IMPORT}, "__version__", "imported"))'`);
      check(imported.code === 0, `import ${IMPORT}`, imported.code === 0 ? lastLine(imported.stdout) : tail(imported));
    }
  } else {
    const target = await exec(
      `TMPDIR="$PWD/.axis-tmp" python3 ${DROP}/${installer.file.filename}/pip install --no-index --find-links ${DROP} --only-binary :all: --require-hashes -r ${DROP}/requirements.txt --target .probe-site ${quiet} && PYTHONPATH=.probe-site python3 -c 'import ${IMPORT}'`,
    );
    check(target.code === 0, "the fallback without a venv: --target and PYTHONPATH", target.code === 0 ? "installed and imported" : tail(target));
  }
  const python = venvOk ? ".venv/bin/python" : "python3";
  const net = await exec(`${python} -c 'import socket; socket.create_connection(("151.101.0.223", 443), timeout=5)'`);
  const netError = lastLine(net.stderr);
  check(
    net.code !== 0 && /OSError|Errno|unreachable|timed out|refused/i.test(netError),
    "no network from the install's sandbox",
    net.code !== 0 ? netError || `exit ${net.code}` : "a connection to PyPI's address opened",
  );
  const victim = packages[0].file.filename;
  const tampered = await exec(
    `rm -rf .probe-tampered .probe-target && cp -r ${DROP} .probe-tampered && python3 -c 'open(".probe-tampered/${victim}", "ab").write(b"0")' && ` +
      `TMPDIR="$PWD/.axis-tmp" ${python} ${DROP}/${installer.file.filename}/pip install --no-index --find-links .probe-tampered --only-binary :all: --require-hashes -r .probe-tampered/requirements.txt --target .probe-target ${quiet}`,
  );
  const said = `${tampered.stdout || ""}\n${tampered.stderr || ""}`;
  check(tampered.code !== 0 && /hash/i.test(said), "a wheel changed after delivery is refused", tampered.code !== 0 ? lastLine(said.replace(/\n+$/, "")) : "it installed");

  console.log("== after the session ends");
  await executor.close();
  const venvOnHost = join(ws, ".venv");
  if (existsSync(venvOnHost)) {
    note(
      ".venv after the session ended",
      `came back to the host's lease directory: ${countFiles(venvOnHost)} files; bin/python ${existsSync(join(venvOnHost, "bin", "python")) ? "came back" : "did not (a link)"}`,
    );
  } else {
    note(".venv after the session ended", "did not come back to the host's lease directory");
  }
  return finish(out, report);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
