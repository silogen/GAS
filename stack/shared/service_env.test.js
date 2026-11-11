// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What install_service_accounts.sh writes to broker.env and gateway.env
// (platforms/halo/service_env.sh), read as the broker and the gateway read it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { layaResolvable } from "./gas_profile.js";
import { digestFile } from "./policy_digest.js";
import { subagentLimits } from "./subagent_limits.js";

const SERVICE_ENV = fileURLToPath(new URL("../platforms/halo/service_env.sh", import.meta.url));
const CHECK = fileURLToPath(new URL("../scripts/production_env_check.mjs", import.meta.url));
const HARNESS_CHECK = fileURLToPath(new URL("../scripts/harness_env_check.mjs", import.meta.url));
const skip = process.platform === "win32" ? "the installed services are Linux" : false;

const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

/** KEY=VALUE lines as systemd reads an EnvironmentFile: a later line wins. */
const envOf = (text) =>
  Object.fromEntries(
    text
      .split("\n")
      .map((line) => line.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/))
      .filter(Boolean)
      .map((m) => [m[1], m[2]]),
  );

/** broker_env, gateway_env and cred_env as the installer runs them (set -euo pipefail). */
function generated({ profile = "production", noDc = 0, extra = [], catalog = "", token = "/etc/gas/defenseclaw.token", cred = 0, person = 0, servers = "", harness = "host", harnessArgv = "" } = {}) {
  const script = `
set -euo pipefail
. ${q(SERVICE_ENV)}
uid_of(){ echo 990; }
gid_of(){ echo 961; }
HARNESS=${q(harness)} HARNESS_ARGV=${q(harnessArgv)}
PROFILE=${q(profile)} DESK_USER=test OPT=/opt/gas ETC=/etc/gas VAR=/var/lib/gas BROKER=/var/lib/gas-broker AUDIT=/var/lib/gas-audit
TPM_HANDLE=0x81010021 WITNESS_URL=https://witness.example:13470 GW_PORT=13400 NO_DC=${noDc} DC_API_PORT=18970 CRED=${cred} CRED_PORT=13410 PERSON=${person}
APPROVERS=() EXTRA_ENV=(${extra.map(q).join(" ")})
broker_env
echo ---
gateway_env ${q(catalog)} ${q(token)} ${q(servers)}
echo ---
cred_env
`;
  const r = spawnSync("bash", ["-c", script], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const [broker, gateway, credential] = r.stdout.split("---\n");
  return { broker: envOf(broker), gateway: envOf(gateway), gatewayText: gateway, cred: envOf(credential) };
}

test("a person server: the gateway and the credential proxy read one list; the proxy runs without an App, with its store and sign-in socket", { skip }, () => {
  const personOnly = generated({ person: 1, servers: "/etc/gas/mcp-servers.json" });
  assert.equal(personOnly.gateway.GAS_MCP_SERVERS, "/etc/gas/mcp-servers.json");
  assert.equal(personOnly.gateway.GATEWAY_CREDENTIAL_TICKET_SOCK, "/run/gas-cred/ticket.sock");
  assert.equal(personOnly.gateway.GAS_SIGNIN_SOCK, "/run/gas-cred/signin.sock");
  assert.equal(personOnly.gateway.GATEWAY_CREDENTIAL_PROXY, undefined, "no App, no git hop");
  assert.equal(personOnly.cred.GAS_MCP_SERVERS, personOnly.gateway.GAS_MCP_SERVERS);
  assert.deepEqual(
    [personOnly.cred.CREDENTIAL_PERSON_STORE, personOnly.cred.CREDENTIAL_SIGNIN_SOCK, personOnly.cred.CREDENTIAL_SIGNIN_GID, personOnly.cred.GAS_PEERCRED_BIN],
    ["/var/lib/gas-cred/person-tokens.json", "/run/gas-cred/signin.sock", "961", "/opt/gas/bin/gas-peercred"],
  );
  assert.equal(personOnly.cred.GITHUB_APP_PRIVATE_KEY_FILE, undefined);
  const app = generated({ cred: 1 });
  assert.deepEqual([app.gateway.GATEWAY_CREDENTIAL_PROXY, app.gateway.GATEWAY_CREDENTIAL_TICKET_SOCK], ["http://127.0.0.1:13410", "/run/gas-cred/ticket.sock"]);
  assert.deepEqual([app.cred.GITHUB_APP_PRIVATE_KEY_FILE, app.cred.CATALOG_PATH, app.cred.CREDENTIAL_SIGNIN_SOCK], ["/etc/gas/github-app.pem", "/etc/gas/catalog.json", undefined]);
  assert.equal(app.gateway.GAS_SIGNIN_SOCK, undefined);
  assert.equal(generated().gateway.GATEWAY_CREDENTIAL_TICKET_SOCK, undefined, "neither: no proxy");
});

test("by default the broker and the gateway both run the production profile, the gateway with DefenseClaw's consult", { skip }, () => {
  const { broker, gateway } = generated();
  assert.equal(broker.GAS_PROFILE, "production");
  assert.equal(gateway.GAS_PROFILE, "production");
  assert.equal(gateway.DEFENSECLAW_CONSULT, "enforce");
  assert.equal(gateway.GAS_LAYOUT, "system");
  assert.equal(broker.GATEWAY_UID, "990");
  assert.equal(broker.LEDGER_WITNESS_PUBKEY_FILE, "/etc/gas/witness-key.pub.pem");
});

test("the installed gateway serves the session door, with the helper that names its caller", { skip }, () => {
  for (const profile of ["production", "dev"]) {
    const { gateway } = generated({ profile });
    assert.equal(gateway.GATEWAY_SESSION_DOOR, "/run/gas-session/door.sock", profile);
    assert.equal(gateway.GATEWAY_SESSION_DOOR_GID, "961", profile);
    assert.equal(gateway.GAS_PEERCRED_BIN, "/opt/gas/bin/gas-peercred", profile);
  }
});

test("--profile dev leaves the gateway on the development defaults; the broker stays production", { skip }, () => {
  const { broker, gateway } = generated({ profile: "dev" });
  assert.equal(gateway.GAS_PROFILE, undefined);
  assert.equal(gateway.DEFENSECLAW_CONSULT, undefined);
  assert.equal(broker.GAS_PROFILE, "production");
  assert.equal(generated({ profile: "dev", noDc: 1 }).gateway.GAS_POLICY_ENGINES, "amd");
});

test("an --env setting the broker enforces reaches broker.env too; the gateway's own stay the gateway's", { skip }, () => {
  const { broker, gateway } = generated({
    extra: [
      "GAS_DELEGATE_DEPTH=1",
      "GAS_DELEGATE_MAX_CHILDREN=2",
      "GAS_DELEGATE_MAX_LIVE=3",
      "AXIS_LEASE_TTL_SEC=600",
      "LEDGER_ROLLBACK_OVERRIDE=witness-down",
      "GAS_HARNESS_TOOLS=none",
    ],
  });
  assert.deepEqual(subagentLimits(broker), { depth: 1, children: 2, live: 3 });
  assert.equal(broker.AXIS_LEASE_TTL_SEC, "600");
  assert.equal(broker.LEDGER_ROLLBACK_OVERRIDE, "witness-down");
  assert.equal(broker.GAS_HARNESS_TOOLS, undefined);
  assert.equal(gateway.GAS_DELEGATE_DEPTH, "1", "the gateway offers delegate by the same depth");
  assert.equal(gateway.GAS_HARNESS_TOOLS, "none");
  // A later line wins, so an --env policy replaces the default on both sides.
  const policy = generated({ extra: ["AXIS_POLICY=/etc/gas/policy.yaml"] });
  assert.equal(policy.broker.AXIS_POLICY, "/etc/gas/policy.yaml");
  assert.equal(policy.gateway.AXIS_POLICY, "/etc/gas/policy.yaml");
});

test("--env cannot set GAS_PROFILE; only --profile chooses it", { skip }, () => {
  for (const extra of [["GAS_PROFILE=dev"], ["GAS_PROFILE="], ["GAS_PROFILE=production"]]) {
    const { broker, gateway } = generated({ extra });
    assert.equal(gateway.GAS_PROFILE, "production", extra.join());
    assert.equal(broker.GAS_PROFILE, "production", extra.join());
  }
  const mixed = generated({ extra: ["GAS_PROFILE=dev", "GAS_HARNESS_TOOLS=none"] });
  assert.equal(mixed.gateway.GAS_PROFILE, "production");
  assert.equal(mixed.gateway.GAS_HARNESS_TOOLS, "none");
  const viaDev = generated({ profile: "dev", extra: ["GAS_PROFILE=production"] });
  assert.equal(viaDev.gateway.GAS_PROFILE, undefined);
  assert.equal(viaDev.broker.GAS_PROFILE, "production");

  const refuse = spawnSync(
    "bash",
    [
      "-c",
      `
set -euo pipefail
. ${q(SERVICE_ENV)}
die(){ echo "$1" >&2; exit 1; }
EXTRA_ENV=('GAS_PROFILE=dev')
for kv in "\${EXTRA_ENV[@]}"; do
  reserved_env "$kv" && die "--env cannot set \${kv%%=*}; use --profile production|dev"
done
`,
    ],
    { encoding: "utf8" },
  );
  assert.equal(refuse.status, 1, refuse.stderr);
  assert.match(refuse.stderr, /cannot set GAS_PROFILE/);

  const dir = mkdtempSync(join(tmpdir(), "service-env-profile-"));
  try {
    const file = join(dir, "gateway.env");
    writeFileSync(file, generated({ extra: ["GAS_PROFILE=dev"] }).gatewayText);
    const r = spawnSync(process.execPath, [CHECK, file], { encoding: "utf8" });
    assert.equal(r.status, 1, r.stdout);
    assert.ok(
      r.stdout.split("\n").some((line) => line.includes("AXIS_SELECTOR_MODEL")),
      r.stdout,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the generated gateway settings pass the production check once it has the selector model", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "service-env-"));
  try {
    const token = join(dir, "defenseclaw.token");
    writeFileSync(token, "t");
    const check = (settings) => {
      const file = join(dir, "gateway.env");
      writeFileSync(file, generated({ token, ...settings }).gatewayText);
      const r = spawnSync(process.execPath, [CHECK, file], { encoding: "utf8" });
      return { code: r.status, reasons: r.stdout.split("\n").filter(Boolean) };
    };
    const laya = layaResolvable() ? [] : ["llm cross-check needs @receptron/laya"];
    const selector = ["AXIS_SELECTOR_MODEL=Qwen3-Coder-30B-A3B-Instruct-GGUF"];

    const bare = check({});
    assert.equal(bare.code, 1);
    assert.deepEqual(bare.reasons, ["llm selector needs AXIS_SELECTOR_MODEL", ...laya]);
    assert.deepEqual(check({ extra: selector }).reasons, laya, "the stack's own catalog ships pinned");

    const catalog = join(dir, "catalog.json");
    writeFileSync(catalog, "{}\n");
    writeFileSync(join(dir, "catalog.digest"), `${digestFile(catalog)}\n`);
    assert.deepEqual(check({ catalog, extra: selector }).reasons, laya, "an installed catalog with the pin the installer writes");
    writeFileSync(catalog, '{"changed": true}\n');
    assert.ok(check({ catalog, extra: selector }).reasons.some((r) => r.startsWith("catalog pin")));

    const amdOnly = check({ noDc: 1, extra: selector });
    assert.ok(amdOnly.reasons.some((r) => r.startsWith("GAS_POLICY_ENGINES=amd")), amdOnly.reasons.join("; "));

    const servers = join(dir, "mcp-servers.json");
    writeFileSync(servers, JSON.stringify([{ name: "github", url: "https://api.githubcopilot.com/mcp/", auth: "person", oauth: { authorization_server: "https://github.com/login/oauth", scopes: ["repo"] } }]));
    assert.deepEqual(check({ servers, person: 1, extra: selector }).reasons, laya, "a person server, with the door and the ticket socket the installer writes");
    assert.ok(check({ servers, person: 0, extra: selector }).reasons.some((r) => /needs GATEWAY_CREDENTIAL_TICKET_SOCK/.test(r)), "and refused without the proxy");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** What the gateway's start-up check says about this gateway.env text. */
function harnessCheck(text) {
  const dir = mkdtempSync(join(tmpdir(), "service-env-harness-"));
  try {
    const file = join(dir, "gateway.env");
    writeFileSync(file, text);
    const r = spawnSync(process.execPath, [HARNESS_CHECK, file], { encoding: "utf8" });
    return { code: r.status, reasons: r.stdout.split("\n").filter(Boolean) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const CLAUDE = JSON.stringify(["/harness/bin/claude", "-p", "say \"hi\"", "--bare"]);

test("--harness host keeps the harness on the host, and the gateway starts", { skip }, () => {
  for (const profile of ["production", "dev"]) {
    const { gateway, gatewayText } = generated({ profile, harness: "host" });
    assert.equal(gateway.HARNESS_IN_VM, "0", profile);
    assert.equal(gateway.HARNESS_ARGV, undefined, profile);
    assert.deepEqual(harnessCheck(gatewayText), { code: 0, reasons: [] }, profile);
  }
});

test("--harness vm writes the argv as systemd reads it back, and the gateway starts", { skip }, () => {
  const { gateway, gatewayText } = generated({ harness: "vm", harnessArgv: CLAUDE });
  assert.equal(gateway.HARNESS_IN_VM, "1");
  assert.equal(gateway.HARNESS_ARGV, `'${CLAUDE}'`, "single quotes: systemd reads double quotes anywhere as quoting");
  assert.deepEqual(harnessCheck(gatewayText), { code: 0, reasons: [] });
  const bad = harnessCheck(generated({ harness: "vm", harnessArgv: '"/harness/bin/claude"' }).gatewayText);
  assert.equal(bad.code, 1);
  assert.deepEqual(bad.reasons, ["HARNESS_ARGV must be a JSON array of strings"]);
});

test("a gateway.env without a harness mode is refused for the missing HARNESS_ARGV, as the gateway refuses it (#107)", { skip }, () => {
  const old = generated({ harness: "" });
  assert.equal(old.gateway.HARNESS_IN_VM, undefined);
  assert.deepEqual(harnessCheck(old.gatewayText), { code: 1, reasons: ["HARNESS_IN_VM=1 needs HARNESS_ARGV, the harness the session VM starts"] });
});

test("--env cannot set HARNESS_IN_VM or HARNESS_ARGV; only --harness chooses them", { skip }, () => {
  const { gateway } = generated({ harness: "host", extra: ["HARNESS_IN_VM=1", `HARNESS_ARGV=${CLAUDE}`, "GAS_HARNESS_TOOLS=none"] });
  assert.equal(gateway.HARNESS_IN_VM, "0");
  assert.equal(gateway.HARNESS_ARGV, undefined);
  assert.equal(gateway.GAS_HARNESS_TOOLS, "none");
  const channelOff = generated({ harness: "vm", harnessArgv: CLAUDE, extra: ["GATEWAY_CHANNEL=0"] });
  assert.deepEqual(harnessCheck(channelOff.gatewayText).reasons, ["HARNESS_IN_VM=1 needs GATEWAY_CHANNEL=1"]);
});
