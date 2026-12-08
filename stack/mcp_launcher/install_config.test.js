// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

import { loadOutsideLimits } from "../shared/outside_containment.js";
import { digestFile } from "../shared/policy_digest.js";
import { composePolicy, containedEntries, hostProblems, installProblems, writeInstall } from "./install_config.mjs";

const HALO = join(dirname(fileURLToPath(import.meta.url)), "../platforms/halo");
const BASE = readFileSync(join(HALO, "axis-policy-outside-mcp.yaml"), "utf8");
const LIMITS = loadOutsideLimits(HALO);
const qa = { name: "qa", command: "/opt/mcp/qa/bin/node", args: ["/opt/mcp/qa/server.mjs"], read: ["/opt/mcp/qa"] };

test("containedEntries: the stdio entries that do not say contain: false", () => {
  const list = [qa, { ...qa, name: "loose", contain: false }, { name: "docs", url: "https://docs.example/mcp" }];
  assert.deepEqual(containedEntries(list).map((e) => e.name), ["qa"]);
  assert.throws(() => containedEntries({}), /must be a JSON list/);
  assert.throws(() => containedEntries([{ ...qa, read: "/opt" }]), /read must be a list/);
});

test("installProblems: the home, GAS's folders and --protect paths are out of reach; a clean entry has none", () => {
  const entries = containedEntries([qa]);
  assert.deepEqual(installProblems(entries, { home: "/home/alice", limits: LIMITS }), []);
  const home = containedEntries([{ ...qa, command: "/home/alice/mcp/node", read: ["/home/alice/mcp"] }]);
  assert.match(installProblems(home, { home: "/home/alice", limits: LIMITS }).join(), /qa: read: \/home\/alice\/mcp overlaps \/home\/alice/);
  const etc = containedEntries([{ ...qa, command: "/usr/bin/node", read: ["/etc"] }]);
  assert.match(installProblems(etc, { limits: LIMITS }).join(), /overlaps \/etc\/gas/);
  const ledger = containedEntries([{ ...qa, command: "/srv/x/node", read: ["/srv"] }]);
  assert.match(installProblems(ledger, { protect: ["/srv/gw/audit.db"], limits: LIMITS }).join(), /overlaps \/srv\/gw\/audit.db/);
});

test("composePolicy without hosts: the base, its paths, its run folder, its account, and no network", () => {
  const [e] = containedEntries([{ ...qa, read: ["/opt/mcp/qa", "/opt/node-22"] }]);
  const present = new Set(["/usr", "/lib", "/bin", "/etc/ssl", "/etc/passwd", "/etc/ld.so.cache", "/dev/null", "/dev/zero", "/dev/urandom"]);
  const doc = parseYaml(composePolicy(BASE, e, { exists: (p) => present.has(p) }));
  assert.equal(doc.name, "outside-mcp-qa");
  assert.deepEqual(doc.filesystem.read_only, ["/usr", "/lib", "/bin", "/etc/ssl", "/etc/passwd", "/etc/ld.so.cache", "/dev/urandom", "/opt/mcp/qa", "/opt/node-22"]);
  assert.deepEqual(doc.filesystem.read_write, ["/dev/null", "/dev/zero", "/run/gas-mcp/qa"]);
  assert.equal(doc.filesystem.compatibility, "hard_requirement");
  assert.equal(doc.process.run_as_user, "gas-mcp-qa");
  assert.deepEqual(doc.process.blocked_syscalls, ["ptrace", "mount", "bpf", "io_uring_setup"]);
  assert.deepEqual(doc.network, { mode: "block" });
  assert.equal(doc.filesystem.deny, undefined, "nothing is granted that a deny would have to carve out");
});

test("composePolicy with hosts: AXIS's proxy, those hosts its only endpoints", () => {
  const [e] = containedEntries([{ ...qa, hosts: ["api.example.com:443", "10.0.0.5:8443"] }]);
  const doc = parseYaml(composePolicy(BASE, e, { exists: () => true }));
  assert.deepEqual(doc.network, {
    mode: "proxy",
    policies: [{ name: "qa", endpoints: [{ host: "api.example.com", port: 443 }, { host: "10.0.0.5", port: 8443 }] }],
  });
});

const scratch = (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-install-config-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};
const [covtest] = containedEntries([{ name: "covtest", command: "/opt/mcp/covtest/bin/node", args: [], read: ["/opt/mcp/covtest"] }]);
const account = (uid, gid, shell) => `gas-mcp-covtest:x:${uid}:${gid}::/var/lib/gas-mcp/covtest:${shell}\n`;
const accountProblems = ({ problems }) => problems.filter((p) => /no account|root's uid|login account/.test(p));

test("hostProblems: a server's account must exist, not be root's, and not log in", () => {
  const none = hostProblems(covtest, { passwd: "root:x:0:0::/root:/bin/bash\n" });
  assert.equal(none.account, null);
  assert.deepEqual(accountProblems(none), ["no account gas-mcp-covtest"]);

  const root = hostProblems(covtest, { passwd: account(0, 0, "/bin/bash") });
  assert.deepEqual(accountProblems(root), ["gas-mcp-covtest is root's uid or gid", "gas-mcp-covtest is a login account (shell /bin/bash)"]);
  assert.deepEqual(accountProblems(hostProblems(covtest, { passwd: account(990, 0, "/usr/sbin/nologin") })), ["gas-mcp-covtest is root's uid or gid"]);

  const good = hostProblems(covtest, { passwd: account(990, 990, "/usr/sbin/nologin") });
  assert.deepEqual(good.account, { name: "gas-mcp-covtest", uid: 990, gid: 990, shell: "/usr/sbin/nologin" });
  assert.deepEqual(accountProblems(good), []);
  assert.ok(good.problems.some((p) => p.startsWith("command: ")), "a command not on this host cannot be root's");
});

test("hostProblems: a command only root can change, nor any folder above it", { skip: process.platform !== "linux" }, (t) => {
  const command = join(scratch(t), "node");
  writeFileSync(command, "#!/bin/sh\n");
  chmodSync(command, 0o666);
  const entry = { ...covtest, command, read: [] };
  const { problems } = hostProblems(entry, { passwd: account(990, 990, "/usr/sbin/nologin") });
  assert.ok(problems.some((p) => new RegExp(`^command: ${command} (belongs to uid \\d+, not root|is writable by others)$`).test(p)), problems.join("\n"));
});

const POLICY = "axis-policy-outside-mcp";

test("writeInstall refuses a base policy that is missing, unpinned or fails its pin, and a missing limits file", (t) => {
  const policies = scratch(t);
  const out = join(scratch(t), "out");
  const opts = { policyDir: policies, out, socketGid: 1000, axis: "/opt/gas-mcp/bin/axis" };
  assert.throws(() => writeInstall([], opts), /ENOENT/);
  copyFileSync(join(HALO, `${POLICY}.yaml`), join(policies, `${POLICY}.yaml`));
  assert.throws(() => writeInstall([], opts), /fails its pin \(sha256:[0-9a-f]{64} against none\)/);
  copyFileSync(join(HALO, `${POLICY}.digest`), join(policies, `${POLICY}.digest`));
  assert.throws(() => writeInstall([], opts), /outside-mcp-limits: outside_limits_missing/);
  writeFileSync(join(policies, `${POLICY}.yaml`), `${readFileSync(join(policies, `${POLICY}.yaml`), "utf8")}# edited\n`);
  assert.throws(() => writeInstall([], opts), /fails its pin/);
  assert.equal(existsSync(join(out, "launcher.json")), false, "nothing is written for a policy that fails its pin");
});

test("writeInstall writes the launcher's config 0600, and refuses a server whose account the host lacks", (t) => {
  const out = join(scratch(t), "out");
  const opts = { policyDir: HALO, out, socketGid: 1234, axis: "/opt/gas-mcp/bin/axis" };
  const cfg = writeInstall([], opts);
  assert.deepEqual(cfg.servers, {});
  assert.equal(cfg.version, 1);
  assert.equal(cfg.socket, "/run/gas-mcp/launcher.sock");
  assert.equal(cfg.socket_gid, 1234);
  assert.equal(cfg.token_file, join(out, "launcher.token"));
  assert.equal(cfg.unshare, "/usr/bin/unshare");
  assert.equal(cfg.mkfifo, "/usr/bin/mkfifo");
  assert.equal(cfg.base_policy_digest, digestFile(join(HALO, "axis-policy-outside-mcp.yaml")));
  assert.deepEqual(JSON.parse(readFileSync(join(out, "launcher.json"), "utf8")), cfg);
  if (process.platform !== "win32") assert.equal(statSync(join(out, "launcher.json")).mode & 0o777, 0o600);

  const custom = writeInstall([], { ...opts, unshare: "/opt/bin/unshare", mkfifo: "/opt/bin/mkfifo" });
  assert.equal(custom.unshare, "/opt/bin/unshare");
  assert.equal(custom.mkfifo, "/opt/bin/mkfifo");

  assert.throws(() => writeInstall([covtest], opts), /^Error: covtest: no account gas-mcp-covtest/);
});

// The installer's own command line, as install_mcp_launcher.sh calls it.
const cli = (t, args, servers = [qa]) => {
  const file = join(scratch(t), "servers.json");
  writeFileSync(file, JSON.stringify(servers));
  const run = (...rest) =>
    spawnSync(process.execPath, [fileURLToPath(new URL("./install_config.mjs", import.meta.url)), ...rest.map((a) => (a === "FILE" ? file : a))], {
      encoding: "utf8",
      env: { ...process.env, AXIS_POLICY_DIR: HALO },
      timeout: 20_000,
    });
  return run(...args);
};

test("install_config check and names: a clean list is none refused, and names are one per line", (t) => {
  const check = cli(t, ["check", "FILE"]);
  assert.equal(check.status, 0, check.stderr);
  assert.equal(check.stdout, "1 contained server(s), none refused\n");
  const names = cli(t, ["names", "FILE"], [qa, { ...qa, name: "second" }, { ...qa, name: "loose", contain: false }]);
  assert.equal(names.stdout, "qa\nsecond\n");
});

test("install_config check: --home and --protect paths are out of reach, and each problem is printed", (t) => {
  const home = cli(t, ["check", "FILE", "--home", "/opt/mcp"]);
  assert.equal(home.status, 2);
  assert.match(home.stderr, /^cannot be contained: qa: read: \/opt\/mcp\/qa overlaps \/opt\/mcp, /m);
  const protect = cli(t, ["check", "FILE", "--protect", "/opt/mcp/qa/audit.db"]);
  assert.equal(protect.status, 2);
  assert.match(protect.stderr, /overlaps \/opt\/mcp\/qa\/audit.db/);
});

test("install_config refuses a missing file argument, an unknown command or option, and an option without a value", (t) => {
  assert.match(cli(t, []).stderr, /^install_config: usage: install_config\.mjs check\|names\|write/);
  assert.match(cli(t, ["frobnicate", "FILE"]).stderr, /install_config: unknown command frobnicate/);
  assert.match(cli(t, ["check", "FILE", "--bogus", "x"]).stderr, /install_config: unknown option --bogus/);
  assert.match(cli(t, ["check", "FILE", "--home"]).stderr, /install_config: --home needs a value/);
  for (const args of [[], ["frobnicate", "FILE"], ["check", "FILE", "--bogus", "x"]]) assert.equal(cli(t, args).status, 2);
});

test("install_config write needs --out, --socket-gid and --axis, and stops at a host that lacks the server's account", (t) => {
  const bare = cli(t, ["write", "FILE"]);
  assert.equal(bare.status, 2);
  assert.match(bare.stderr, /install_config: write needs --out, --socket-gid and --axis/);
  const out = join(scratch(t), "out");
  const lacking = cli(t, ["write", "FILE", "--out", out, "--socket-gid", "1000", "--axis", "/opt/gas-mcp/bin/axis"], [{ ...qa, name: "covtest" }]);
  assert.equal(lacking.status, 2);
  assert.match(lacking.stderr, /install_config: covtest: no account gas-mcp-covtest/);
  assert.equal(existsSync(join(out, "launcher.json")), false);
});
