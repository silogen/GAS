// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What install_service_accounts.sh writes to broker.env and gateway.env
// (platforms/halo/service_env.sh), read as the broker and the gateway read it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { authorityFixture } from "./authority_test_support.js";
import { parseEnvFile } from "./env_file.js";
import { harnessLaunchFromEnv } from "./harness_launch.js";
import { HARNESS_TODO_TOOLS } from "./ingress.js";
import { removedSettingKeys, removedSettingsReasons } from "./gas_profile.js";
import { digestFile } from "./policy_digest.js";
import { subagentLimits } from "./subagent_limits.js";

const SERVICE_ENV = fileURLToPath(new URL("../platforms/halo/service_env.sh", import.meta.url));
const CHECK = fileURLToPath(new URL("../scripts/production_env_check.mjs", import.meta.url));
const HARNESS_CHECK = fileURLToPath(new URL("../scripts/harness_env_check.mjs", import.meta.url));
const skip = process.platform === "win32" ? "the installed services are Linux" : false;

const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
const UNSIGNED = "GAS_AUTHORITY_MANIFEST unset";

const envOf = parseEnvFile;

/** broker_env, gateway_env and cred_env as the installer runs them (set -euo pipefail). */
function generated({ profile = "production", noDc = 0, extra = [], catalog = "", token = "/etc/gas/defenseclaw.token", cred = 0, person = 0, servers = "", harness = "host", harnessArgv = "", harnessArgvDefault = 0, harnessLaunch = "", localModel = "", manifest = "", anchors = "", registryHop = "", selectorUid = "999" } = {}) {
  const script = `
set -euo pipefail
. ${q(SERVICE_ENV)}
uid_of(){ echo 990; }
gid_of(){ echo 961; }
HARNESS=${q(harness)} HARNESS_ARGV=${q(harnessArgv)} HARNESS_ARGV_DEFAULT=${harnessArgvDefault} HARNESS_LAUNCH=${q(harnessLaunch)} LOCAL_MODEL=${q(localModel)} SELECTOR_UID=${q(selectorUid)}
REGISTRY_HOP=${q(registryHop)}
PROFILE=${q(profile)} DESK_USER=test OPT=/opt/gas ETC=/etc/gas VAR=/var/lib/gas BROKER=/var/lib/gas-broker AUDIT=/var/lib/gas-audit
TPM_HANDLE=0x81010021 WITNESS_URL=https://witness.example:13470 GW_PORT=13400 NO_DC=${noDc} DC_API_PORT=18970 CRED=${cred} CRED_PORT=13410 PERSON=${person}
APPROVERS=() EXTRA_ENV=(${extra.map(q).join(" ")})
AUTHORITY_MANIFEST=${q(manifest)} AUTHORITY_ANCHORS=${q(anchors)}
broker_env ${q(catalog)}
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

/** service_env.sh's functions in bash, with the installer's settings. */
function sh(body) {
  const r = spawnSync(
    "bash",
    [
      "-c",
      `
set -euo pipefail
. ${q(SERVICE_ENV)}
uid_of(){ echo 990; }
gid_of(){ echo 961; }
PROFILE=production DESK_USER=test OPT=/opt/gas ETC=/etc/gas VAR=/var/lib/gas BROKER=/var/lib/gas-broker AUDIT=/var/lib/gas-audit
TPM_HANDLE=0x81010021 WITNESS_URL=https://witness.example:13470 GW_PORT=13400 NO_DC=0 DC_API_PORT=18970 CRED=0 CRED_PORT=13410 PERSON=0
APPROVERS=() EXTRA_ENV=()
${body}
`,
    ],
    { encoding: "utf8" },
  );
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
}

/** kept_env on a gateway.env with this text. */
function kept(text) {
  const dir = mkdtempSync(join(tmpdir(), "service-env-kept-"));
  try {
    const file = join(dir, "gateway.env");
    writeFileSync(file, text);
    return sh(`kept_env ${q(file)}`).split("\n").filter(Boolean);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("renamed_env names GAS_SELECTOR for LEMON_CLASSIFY_MODE, and nothing for a current setting", { skip }, () => {
  assert.equal(sh("renamed_env LEMON_CLASSIFY_MODE=llm").trim(), "GAS_SELECTOR");
  assert.equal(sh("renamed_env GAS_SELECTOR=llm || echo none").trim(), "none");
  assert.equal(sh("renamed_env LEMON_CLASSIFY=on || echo none").trim(), "none", "a removed setting is not a renamed one");
});

test("an upgrade keeps LEMON_CLASSIFY_MODE as GAS_SELECTOR, and --env refuses the old name", () => {
  const text = readFileSync(fileURLToPath(new URL("../platforms/halo/install_service_accounts.sh", import.meta.url)), "utf8");
  const rename = text.indexOf('if now="$(renamed_env "$kv")"; then');
  const kept = text.indexOf('KEPT+=("$kv")');
  assert.ok(rename > 0 && rename < kept, "a kept line is renamed before it is kept");
  assert.match(text, /kv="\$now=\$\{kv#\*=\}" k="\$now"/);
  assert.match(text, /DROPPED\+=\("\$k \(renamed \$now, which is set\)"\)/, "the old line goes when the new name is set too");
  assert.match(text, /now="\$\(renamed_env "\$kv"\)" && die "--env \$\{kv%%=\*\} was renamed \$now: give --env \$now=\$\{kv#\*=\}"/);
});

function selectorUpgrade(t, text, { unset = [], extra = [] } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "service-env-selector-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "gateway.env");
  writeFileSync(file, text);
  const installer = readFileSync(fileURLToPath(new URL("../platforms/halo/install_service_accounts.sh", import.meta.url)), "utf8");
  const plan = installer.match(/^NEW_ENV=[\s\S]*?(?=^from_env\(\))/m)?.[0];
  assert.ok(plan, "run the actual installer's environment plan without installing services");
  const output = sh(`
    die(){ echo "$*" >&2; exit 2; }
    OLD_GW=${q(file)} NODE=${q(process.execPath)} STACK=${q(fileURLToPath(new URL("../", import.meta.url)))}
    UNSET=(${unset.map(q).join(" ")}) EXTRA_ENV=(${extra.map(q).join(" ")})
    ${plan}
    printf '%s\\n' "\${#EXTRA_ENV[@]}" "\${EXTRA_ENV[@]}"
  `);
  const [count, ...values] = output.slice(0, -1).split("\n");
  assert.equal(values.length, Number(count));
  return values;
}

test("AXIS experiment never persists through Halo installation or upgrade", { skip }, (t) => {
  for (const profile of ["production", "dev"]) {
    for (const value of ["per_call", "per_lease", "none", ""]) {
      const kv = `GAS_EXPERIMENTAL_AXIS_MODE=${value}`;
      const { broker, gateway } = generated({ profile, extra: [kv] });
      for (const env of [broker, gateway]) assert.ok(!Object.hasOwn(env, "GAS_EXPERIMENTAL_AXIS_MODE"));
      assert.deepEqual(selectorUpgrade(t, `  ${kv}\n`), []);
    }
  }
});

test("AXIS experiment is refused in any installed environment file, even one claiming user layout", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "service-env-mode-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "gateway.env");
  for (const value of ["per_call", "none", ""]) {
    writeFileSync(file, `GAS_PROFILE=dev\nGAS_LAYOUT=user\n  GAS_EXPERIMENTAL_AXIS_MODE =${value}\n`);
    const r = spawnSync(process.execPath, [CHECK, file], { encoding: "utf8" });
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stdout, /GAS_EXPERIMENTAL_AXIS_MODE/);
  }
});

test("the upgrade preserves an effective legacy selector when the current name is blank", { skip }, (t) => {
  for (const blank of ["", " \t", "'  '", '" "', "\\ ", "\\\t"]) {
    assert.deepEqual(selectorUpgrade(t, `GAS_SELECTOR=${blank}\n  LEMON_CLASSIFY_MODE \t= 'laya'\n`), ["GAS_SELECTOR= 'laya'"]);
    assert.deepEqual(selectorUpgrade(t, `LEMON_CLASSIFY_MODE=laya\nGAS_SELECTOR=${blank}\n`), ["GAS_SELECTOR=laya"]);
  }
});

test("a selector upgrade honors a set new value and explicit installer choices", { skip }, (t) => {
  const old = "LEMON_CLASSIFY_MODE=laya\n";
  assert.deepEqual(selectorUpgrade(t, ""), []);
  assert.deepEqual(selectorUpgrade(t, "", { unset: ["GAS_SELECTOR"] }), []);
  assert.deepEqual(selectorUpgrade(t, old), ["GAS_SELECTOR=laya"]);
  assert.deepEqual(selectorUpgrade(t, `${old}GAS_SELECTOR=llm\n`), ["GAS_SELECTOR=llm"]);
  assert.deepEqual(selectorUpgrade(t, `${old}GAS_SELECTOR= \n`, { unset: ["LEMON_CLASSIFY_MODE"] }), ["GAS_SELECTOR= "]);
  assert.deepEqual(selectorUpgrade(t, old, { extra: ["GAS_SELECTOR=keyword"] }), ["GAS_SELECTOR=keyword"]);
  assert.deepEqual(selectorUpgrade(t, old, { unset: ["LEMON_CLASSIFY_MODE"] }), []);
  assert.deepEqual(selectorUpgrade(t, old, { unset: ["GAS_SELECTOR"] }), []);
});

test("installer_keys: every key gateway_env writes itself, in any configuration, and no operator's", { skip }, () => {
  const keys = sh("installer_keys").split("\n").filter(Boolean);
  for (const k of ["GAS_LAYOUT", "GAS_PROFILE", "AXIS_USER", "GATEWAY_DESK_USERS_FILE", "GATEWAY_PORT", "DEFENSECLAW_URL", "DEFENSECLAW_CONSULT", "GAS_POLICY_ENGINES", "APPROVER_GATEWAY_SOCKET", "AXIS_CATALOG", "GAS_MCP_SERVERS", "GATEWAY_CREDENTIAL_PROXY", "GAS_SIGNIN_SOCK", "HARNESS_IN_VM"]) {
    assert.ok(keys.includes(k), k);
  }
  for (const k of ["FRONTIER_AUTH_KEY", "FRONTIER_UPSTREAM", "AXIS_SELECTOR_MODEL", "GAS_HARNESS_TOOLS", "AXIS_POLICY"]) {
    assert.ok(!keys.includes(k), k);
  }
});

test("a re-run keeps the --env settings and the lines added by hand, and only those", { skip }, () => {
  const { gatewayText } = generated({ extra: ["AXIS_SELECTOR_MODEL=Qwen3", "DEFENSECLAW_CONSULT=observe"] });
  const lines = gatewayText.split("\n");
  // A hand edit of one of the installer's own lines, above the mark, is not kept.
  const edited = lines.map((l) => (l.startsWith("GATEWAY_BIND=") ? "GATEWAY_BIND=0.0.0.0" : l));
  // FRONTIER_UPSTREAM added above the mark, FRONTIER_AUTH_KEY appended.
  edited.splice(2, 0, "FRONTIER_UPSTREAM=https://api.anthropic.com");
  const text = `${edited.join("\n").trimEnd()}\nFRONTIER_AUTH_KEY=sk-secret\nFRONTIER_AUTH_KEY=sk-newer\n`;
  // One line per key, in the order the keys first appear, with the last value.
  assert.deepEqual(kept(text), [
    "FRONTIER_UPSTREAM=https://api.anthropic.com",
    "DEFENSECLAW_CONSULT=observe",
    "AXIS_SELECTOR_MODEL=Qwen3",
    "FRONTIER_AUTH_KEY=sk-newer",
  ]);
});

test("a --harness host install's HARNESS_IN_VM is the installer's, not a kept setting", { skip }, () => {
  const { gatewayText } = generated({ harness: "host", extra: ["AXIS_SELECTOR_MODEL=Qwen3"] });
  assert.match(gatewayText, /^HARNESS_IN_VM=0$/m);
  assert.deepEqual(kept(gatewayText), ["AXIS_SELECTOR_MODEL=Qwen3"]);
});

test("a gateway.env from before the mark: its --env lines follow the installer's, so a key written twice keeps its last line", { skip }, () => {
  const { gatewayText } = generated({ extra: ["AXIS_SELECTOR_MODEL=Qwen3", "GATEWAY_BIND=0.0.0.0", 'GAS_MCP_SERVERS=[{"name":"x","command":"y"}]'] });
  const legacy = gatewayText
    .split("\n")
    .filter((l) => !l.startsWith("# Kept across re-runs"))
    .join("\n");
  assert.ok(!legacy.includes("Kept across"), "the old format has no mark");
  assert.deepEqual(kept(`${legacy}FRONTIER_AUTH_KEY=sk\n`), [
    "GATEWAY_BIND=0.0.0.0",
    "AXIS_SELECTOR_MODEL=Qwen3",
    'GAS_MCP_SERVERS=[{"name":"x","command":"y"}]',
    "FRONTIER_AUTH_KEY=sk",
  ]);
  // The list the installer kept in /etc/gas was --mcp-servers, not --env.
  const installed = generated({ servers: "/etc/gas/mcp-servers.json", extra: ["AXIS_SELECTOR_MODEL=Qwen3"] }).gatewayText
    .split("\n")
    .filter((l) => !l.startsWith("# Kept across re-runs"))
    .join("\n");
  assert.deepEqual(kept(installed), ["AXIS_SELECTOR_MODEL=Qwen3"]);
});

test("a second re-run changes nothing: it writes the same settings and keeps the same lines", { skip }, () => {
  const first = generated({ extra: ["AXIS_SELECTOR_MODEL=Qwen3", "DEFENSECLAW_CONSULT=observe"] }).gatewayText;
  const withHand = `${first}FRONTIER_AUTH_KEY=sk\n`;
  const keep1 = kept(withHand);
  const second = generated({ extra: keep1 }).gatewayText;
  assert.deepEqual(envOf(second), envOf(withHand));
  assert.deepEqual(kept(second), keep1);
});

test("the upgrade drops retired settings and LAYA tells the operator what to choose", { skip }, () => {
  const legacy = ["LEMON_CLASSIFY=off", "AXIS_TASK=Run tests", "AXIS_SELECTOR=laya", "AXIS_SUBAGENT_TASK=Inspect", "LAYA=1"];
  const { gatewayText } = generated({ profile: "dev", extra: [...legacy, "AXIS_SELECTOR_MODEL=Qwen3"] });
  const env = envOf(gatewayText);
  const lines = kept(gatewayText);
  assert.deepEqual(lines, [...legacy, "AXIS_SELECTOR_MODEL=Qwen3"]);
  const dropped = sh(`for kv in ${lines.map(q).join(" ")}; do if removed_env "$kv"; then printf '%s\\n' "\${kv%%=*}"; fi; done`).trim().split("\n");
  assert.deepEqual(dropped, legacy.map((kv) => kv.split("=")[0]));
  const reasons = removedSettingsReasons(env);
  assert.deepEqual(reasons.map((r) => r.split(" ")[0]), dropped, "startup and upgrade reject the same settings");
  assert.deepEqual(sh('printf "%s\\n" "${REMOVED_ENV_KEYS[@]}"').trim().split("\n"), removedSettingKeys());
  assert.match(sh("removed_env_notice LAYA=1"), /GAS_SELECTOR=laya/);
  assert.match(reasons.find((r) => r.startsWith("LAYA ")) ?? "", /GAS_SELECTOR=laya/);
});

test("the environment preflight names settings startup no longer accepts", () => {
  const dir = mkdtempSync(join(tmpdir(), "service-env-retired-"));
  try {
    const file = join(dir, "gateway.env");
    for (const profile of ["dev", "production"]) {
      writeFileSync(file, `GAS_PROFILE=${profile}\n  LEMON_CLASSIFY \t= off\nAXIS_SUBAGENT_TASK=Investigate\n`);
      const r = spawnSync(process.execPath, [CHECK, file], { encoding: "utf8" });
      assert.equal(r.status, 1, r.stdout + r.stderr);
      assert.match(r.stdout, /LEMON_CLASSIFY was removed/);
      assert.match(r.stdout, /AXIS_SUBAGENT_TASK was removed/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("installer upgrades recognize whitespace around keys; new options require KEY=VALUE on one line", { skip }, () => {
  const file = "  LAYA \t=1\n\tAXIS_SELECTOR_MODEL = Qwen3 \t\nLAYA=0\n";
  const lines = kept(file);
  assert.deepEqual(lines, ["LAYA=0", "AXIS_SELECTOR_MODEL= Qwen3 \t"]);
  assert.equal(sh(`EXTRA_ENV=(${lines.map(q).join(" ")}); model="$(extra_env_value AXIS_SELECTOR_MODEL)"; model_id_ok "$model"; printf '%s' "$model"`), "Qwen3");
  const legacy = kept("  LAYA \t=1\n");
  assert.deepEqual(legacy, ["LAYA=1"]);
  assert.equal(sh(`removed_env ${q(legacy[0])}; removed_env_notice ${q(legacy[0])}`).trim(),
    "removed from GAS; set GAS_SELECTOR=laya to select LAYA");
  for (const arg of [" KEY=value", "KEY =value", "KEY", "KEY=value\r", "KEY=value\nnext line"]) {
    assert.equal(sh(`if env_assignment_ok ${q(arg)}; then echo accepted; else echo refused; fi`).trim(), "refused");
  }
  assert.equal(sh("env_assignment_ok 'KEY=some words=a value'; echo accepted").trim(), "accepted");
});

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
  assert.deepEqual(
    [broker.BROKER_APPROVER_SOCKET, broker.BROKER_APPROVER_GID],
    ["/run/gas-broker/approver.sock", "961"],
    "the broker always opens the approver's socket, so it never mints on an approval the gateway only names",
  );
});

test("the broker mints from the catalog the gateway pins", { skip }, () => {
  const { broker, gateway } = generated({ catalog: "/etc/gas/catalog.json" });
  assert.equal(broker.AXIS_CATALOG, "/etc/gas/catalog.json");
  assert.equal(broker.AXIS_CATALOG, gateway.AXIS_CATALOG);
  assert.equal(generated().broker.AXIS_CATALOG, undefined, "no installed catalog: both read the stack's own");
});

test("the installed gateway serves the session door, with the helper that names its caller", { skip }, () => {
  for (const profile of ["production", "dev"]) {
    const { gateway } = generated({ profile });
    assert.equal(gateway.GATEWAY_SESSION_DOOR, "/run/gas-session/door.sock", profile);
    assert.equal(gateway.GATEWAY_SESSION_DOOR_GID, "961", profile);
    assert.equal(gateway.GAS_PEERCRED_BIN, "/opt/gas/bin/gas-peercred", profile);
    assert.equal(gateway.GATEWAY_DESK_USERS_FILE, "/etc/gas/desk-users", profile);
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
      "LEDGER_RECOVERY_FILE=/etc/gas/ledger-recovery.json",
      "GAS_HARNESS_TOOLS=none",
    ],
  });
  assert.deepEqual(subagentLimits(broker), { depth: 1, children: 2, live: 3 });
  assert.equal(broker.AXIS_LEASE_TTL_SEC, "600");
  assert.equal(broker.LEDGER_RECOVERY_FILE, "/etc/gas/ledger-recovery.json");
  assert.equal(broker.GAS_HARNESS_TOOLS, undefined);
  assert.equal(gateway.GAS_DELEGATE_DEPTH, "1", "the gateway offers delegate by the same depth");
  assert.equal(gateway.GAS_HARNESS_TOOLS, "none");
  // A later line wins, so an --env policy replaces the default on both sides.
  const policy = generated({ extra: ["AXIS_POLICY=/etc/gas/policy.yaml"] });
  assert.equal(policy.broker.AXIS_POLICY, "/etc/gas/policy.yaml");
  assert.equal(policy.gateway.AXIS_POLICY, "/etc/gas/policy.yaml");
});

test("the gateway sends Claude's local model calls to Lemonade as the installer's model; --env still chooses (#148)", { skip }, () => {
  for (const harness of ["host", "vm"]) {
    const { gateway } = generated({ harness, harnessArgv: harness === "vm" ? '["/harness/bin/claude"]' : "", localModel: "Qwen3-Coder-30B-A3B-Instruct-GGUF" });
    assert.deepEqual([gateway.LEMON_TRANSLATE_LOCAL, gateway.LEMON_MODEL], ["1", "Qwen3-Coder-30B-A3B-Instruct-GGUF"], harness);
  }
  const unknown = generated();
  assert.deepEqual([unknown.gateway.LEMON_TRANSLATE_LOCAL, unknown.gateway.LEMON_MODEL], ["1", undefined], "no model known: the gateway's default");
  const chosen = generated({ localModel: "a", extra: ["LEMON_MODEL=b", "LEMON_TRANSLATE_LOCAL=0"] });
  assert.deepEqual([chosen.gateway.LEMON_TRANSLATE_LOCAL, chosen.gateway.LEMON_MODEL], ["0", "b"]);
});

test("extra_env_value is the last --env value for a key, and nothing for none, under set -euo pipefail", { skip }, () => {
  const value = (extra, key) => {
    const r = spawnSync("bash", ["-c", `set -euo pipefail; . ${q(SERVICE_ENV)}; EXTRA_ENV=(${extra.map(q).join(" ")}); v="$(extra_env_value ${q(key)})"; printf '[%s]' "$v"`], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  assert.equal(value(["AXIS_SELECTOR_MODEL=m1", "X=1", "AXIS_SELECTOR_MODEL=m=2"], "AXIS_SELECTOR_MODEL"), "[m=2]");
  assert.equal(value(["AXIS_SELECTOR_MODEL_X=m"], "AXIS_SELECTOR_MODEL"), "[]");
  assert.equal(value([], "LEMON_MODEL"), "[]");
});

test("lemonade_loaded_model reads model_loaded from Lemonade's health, and is empty when Lemonade is not there", { skip }, () => {
  const loaded = (curl) => {
    const r = spawnSync("bash", ["-c", `set -euo pipefail; . ${q(SERVICE_ENV)}; NODE=${q(process.execPath)}; curl(){ ${curl}; }; v="$(lemonade_loaded_model http://127.0.0.1:13305)"; printf '[%s]' "$v"`], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  assert.equal(loaded(`echo '{"status":"ok","model_loaded":"Qwen3-Coder-30B-A3B-Instruct-GGUF"}'`), "[Qwen3-Coder-30B-A3B-Instruct-GGUF]");
  assert.equal(loaded(`echo '{"status":"ok","model_loaded":null}'`), "[]");
  assert.equal(loaded("echo not-json"), "[]");
  assert.equal(loaded("return 7"), "[]");
  assert.equal(loaded(`echo '{"model_loaded":"unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF:Q4_K_M"}'`), "[unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF:Q4_K_M]");
  for (const answer of ["m\\nGAS_PROFILE=dev", "m\\rGAS_PROFILE=dev", "a b", "a\\u0027b", "a\\\"b", "$(id)", "-m", "x".repeat(201)]) {
    assert.equal(loaded(`echo '{"model_loaded":"${answer}"}'`), "[]", answer);
  }
});

test("a model id that would add a line to gateway.env is not written there", { skip }, () => {
  for (const localModel of ["m\nGAS_PROFILE=dev", "m\rGAS_PROFILE=dev", "a b"]) {
    const { gateway, gatewayText } = generated({ localModel });
    assert.equal(gateway.LEMON_MODEL, undefined, JSON.stringify(localModel));
    assert.equal(gateway.GAS_PROFILE, "production", JSON.stringify(localModel));
    assert.doesNotMatch(gatewayText, /GAS_PROFILE=dev/);
  }
  assert.equal(generated({ localModel: "unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF:Q4_K_M" }).gateway.LEMON_MODEL, "unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF:Q4_K_M");
});

test("the broker reads the catalog the gateway pins, since it stamps each turn's lease with its digest", { skip }, () => {
  const pinned = generated({ catalog: "/etc/gas/catalog.json" });
  assert.equal(pinned.broker.AXIS_CATALOG, "/etc/gas/catalog.json");
  assert.equal(pinned.gateway.AXIS_CATALOG, "/etc/gas/catalog.json");
  const none = generated();
  assert.equal(none.broker.AXIS_CATALOG, undefined);
  assert.equal(generated({ extra: ["ADMISSION_RULES=/etc/gas/rules.yaml"] }).broker.ADMISSION_RULES, "/etc/gas/rules.yaml");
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

test("the generated gateway settings pass the production check once it has the selector model and a manifest", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "service-env-"));
  try {
    const token = join(dir, "defenseclaw.token");
    writeFileSync(token, "t");
    // Without a manifest (the next test gives one) the check names that as well.
    const check = (settings) => {
      const file = join(dir, "gateway.env");
      writeFileSync(file, generated({ token, ...settings }).gatewayText);
      const r = spawnSync(process.execPath, [CHECK, file], { encoding: "utf8" });
      const reasons = r.stdout.split("\n").filter(Boolean);
      assert.ok(reasons.includes(UNSIGNED), reasons.join("; "));
      return { code: r.status, reasons: reasons.filter((why) => why !== UNSIGNED) };
    };
    const selector = ["AXIS_SELECTOR_MODEL=Qwen3-Coder-30B-A3B-Instruct-GGUF"];

    const bare = check({});
    assert.equal(bare.code, 1);
    assert.deepEqual(bare.reasons, ["llm selector needs AXIS_SELECTOR_MODEL"]);
    assert.deepEqual(check({ extra: selector }).reasons, [], "the stack's own catalog ships pinned");

    const catalog = join(dir, "catalog.json");
    writeFileSync(catalog, "{}\n");
    writeFileSync(join(dir, "catalog.digest"), `${digestFile(catalog)}\n`);
    assert.deepEqual(check({ catalog, extra: selector }).reasons, [], "an installed catalog with the pin the installer writes");
    writeFileSync(catalog, '{"changed": true}\n');
    assert.ok(check({ catalog, extra: selector }).reasons.some((r) => r.startsWith("catalog pin")));

    const amdOnly = check({ noDc: 1, extra: selector });
    assert.ok(amdOnly.reasons.some((r) => r.startsWith("GAS_POLICY_ENGINES=amd")), amdOnly.reasons.join("; "));

    const servers = join(dir, "mcp-servers.json");
    writeFileSync(servers, JSON.stringify([{ name: "github", url: "https://api.githubcopilot.com/mcp/", auth: "person", oauth: { authorization_server: "https://github.com/login/oauth", scopes: ["repo"] } }]));
    assert.deepEqual(check({ servers, person: 1, extra: selector }).reasons, [], "a person server, with the door and the ticket socket the installer writes");
    assert.ok(check({ servers, person: 0, extra: selector }).reasons.some((r) => /needs GATEWAY_CREDENTIAL_TICKET_SOCK/.test(r)), "and refused without the proxy");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the broker and the gateway get the installed authority manifest, and the production check reads it", { skip }, (t) => {
  const f = authorityFixture(t, { version: 1 });
  const token = join(f.dir, "defenseclaw.token");
  writeFileSync(token, "t");
  const { broker, gateway, gatewayText } = generated({
    token,
    manifest: f.manifest,
    anchors: f.anchorsPath,
    extra: ["AXIS_SELECTOR_MODEL=Qwen3-Coder-30B-A3B-Instruct-GGUF"],
  });
  for (const env of [broker, gateway]) assert.deepEqual([env.GAS_AUTHORITY_MANIFEST, env.GAS_AUTHORITY_ANCHORS], [f.manifest, f.anchorsPath]);
  const file = join(f.dir, "gateway.env");
  writeFileSync(file, gatewayText);
  const reasons = spawnSync(process.execPath, [CHECK, file], { encoding: "utf8" }).stdout.split("\n").filter(Boolean);
  // Production takes anchors only root could have written, and the catalog only through them.
  const authority = process.getuid() === 0 ? [] : ["authority manifest anchors_insecure", "catalog pin authority_refused"];
  assert.deepEqual(reasons.filter((r) => /authority|catalog pin/i.test(r)), authority, reasons.join("; "));
  assert.equal(generated().broker.GAS_AUTHORITY_MANIFEST, undefined, "nothing installed, nothing named");
});

test("--env cannot set GAS_AUTHORITY_MANIFEST or GAS_AUTHORITY_ANCHORS", { skip }, () => {
  const { broker, gateway } = generated({
    manifest: "/etc/gas/authority/authority.manifest.json",
    anchors: "/etc/gas/trust/authority-anchors.json",
    extra: ["GAS_AUTHORITY_MANIFEST=/tmp/m.json", "GAS_AUTHORITY_ANCHORS=/tmp/a.json"],
  });
  for (const env of [broker, gateway]) {
    assert.equal(env.GAS_AUTHORITY_MANIFEST, "/etc/gas/authority/authority.manifest.json");
    assert.equal(env.GAS_AUTHORITY_ANCHORS, "/etc/gas/trust/authority-anchors.json");
  }
});

/** What the gateway's start-up check says about this gateway.env text. */
function harnessCheck(text, ...args) {
  const dir = mkdtempSync(join(tmpdir(), "service-env-harness-"));
  try {
    const file = join(dir, "gateway.env");
    writeFileSync(file, text);
    const r = spawnSync(process.execPath, [HARNESS_CHECK, file, ...args], { encoding: "utf8" });
    return { code: r.status, reasons: r.stdout.split("\n").filter(Boolean) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("--harness host keeps the harness on the host, and the gateway starts", { skip }, () => {
  for (const profile of ["production", "dev"]) {
    const { gateway, gatewayText } = generated({ profile, harness: "host" });
    assert.equal(gateway.HARNESS_IN_VM, "0", profile);
    assert.equal(gateway.HARNESS_ARGV, undefined, profile);
    assert.deepEqual(harnessCheck(gatewayText), { code: 0, reasons: [] }, profile);
  }
});

test("a gateway.env without a harness mode is refused for the missing HARNESS_ARGV, as the gateway refuses it (#107)", { skip }, () => {
  const old = generated({ harness: "" });
  assert.equal(old.gateway.HARNESS_IN_VM, undefined);
  assert.deepEqual(harnessCheck(old.gatewayText), { code: 1, reasons: ["HARNESS_IN_VM=1 needs HARNESS_ARGV, the harness the session VM starts"] });
});

test("--env cannot set HARNESS_IN_VM, HARNESS_ARGV or its launch record; only --harness chooses them", { skip }, () => {
  const argv = JSON.stringify(["/harness/bin/claude", "-p", "hi"]);
  const { gateway, gatewayText } = generated({ harness: "host", extra: ["HARNESS_IN_VM=1", `HARNESS_ARGV=${argv}`, 'GAS_HARNESS_LAUNCH={"version":1,"tools":[]}', "GAS_HARNESS_TOOLS=none"] });
  assert.equal(gateway.HARNESS_IN_VM, "0");
  assert.equal(gateway.HARNESS_ARGV, undefined);
  assert.equal(gateway.GAS_HARNESS_LAUNCH, undefined);
  assert.equal(gateway.GAS_HARNESS_TOOLS, "none");
  assert.deepEqual(harnessCheck(gatewayText), { code: 0, reasons: [] });
});

// What axis_guest_claude_argv prints, with a prompt that has double quotes and a
// backslash: systemd would read either as quoting or an escape outside single quotes.
const GUEST_ARGV = JSON.stringify(["/harness/bin/claude", "-p", 'Say "PONG" \\ then stop.', "--bare", "--mcp-config", "/home/harness/.mcp.json"]);

test("--harness vm: the gateway serves its channel to gas-channel-socket, and HARNESS_ARGV goes single-quoted and comes back as written", { skip }, () => {
  for (const profile of ["production", "dev"]) {
    const { gateway, gatewayText } = generated({ profile, harness: "vm", harnessArgv: GUEST_ARGV });
    assert.deepEqual(
      [gateway.HARNESS_IN_VM, gateway.GATEWAY_CHANNEL, gateway.AXIS_CHANNEL_DIR, gateway.AXIS_CHANNEL_HTTP_SOCK, gateway.GATEWAY_CHANNEL_GID],
      ["1", "1", "/run/gas-channel/private", "/run/gas-channel/http.sock", "961"],
      profile,
    );
    assert.deepEqual([gateway.AXIS_CHANNEL_BIN, gateway.AXIS_CHANNEL_PRELOAD], ["/opt/gas/bin/axis-channel", "/opt/gas/bin/libaxis_channel.so"]);
    assert.equal(gateway.SANDBOX_SOCKET, "/run/gas-sandbox/helper.sock");
    assert.ok(gatewayText.split("\n").includes(`HARNESS_ARGV='${GUEST_ARGV}'`), gatewayText);
    assert.equal(gateway.HARNESS_ARGV, GUEST_ARGV);
    assert.deepEqual(JSON.parse(gateway.HARNESS_ARGV)[2], 'Say "PONG" \\ then stop.');
    assert.deepEqual([gateway.HARNESS_TTY, gateway.GAS_UNGOVERNED_TOOLS], [undefined, undefined], "a -p run has no terminal");
    assert.deepEqual(harnessCheck(gatewayText), { code: 0, reasons: [] }, profile);
  }
});

test("a harness that is not a -p run starts on a terminal, under refuse, and --env cannot take either away", { skip }, () => {
  const tty = JSON.stringify(["/harness/bin/claude", "--bare", "--prompt-like", 'say \\"-p\\"']);
  for (const profile of ["production", "dev"]) {
    const { gateway, gatewayText } = generated({ profile, harness: "vm", harnessArgv: tty });
    assert.deepEqual([gateway.HARNESS_TTY, gateway.GAS_UNGOVERNED_TOOLS], ["1", "refuse"], profile);
    assert.deepEqual(harnessCheck(gatewayText), { code: 0, reasons: [] }, profile);
  }
  for (const p of ["-p", "--print"]) {
    const { gateway } = generated({ harness: "vm", harnessArgv: JSON.stringify(["/harness/bin/claude", p, "hi"]) });
    assert.equal(gateway.HARNESS_TTY, undefined, p);
  }
  const tty0 = generated({ harness: "vm", harnessArgv: tty, extra: ["HARNESS_TTY=0"] });
  assert.equal(tty0.gateway.HARNESS_TTY, "1", "--env cannot set HARNESS_TTY");
  const loose = generated({ harness: "vm", harnessArgv: tty, extra: ["GAS_UNGOVERNED_TOOLS=strip"] });
  assert.equal(loose.gateway.GAS_UNGOVERNED_TOOLS, "strip", "a later --env line wins, as systemd reads the file");
  assert.equal(harnessCheck(loose.gatewayText).code, 1, "and the gateway's own check refuses it, before the installer changes anything");
  assert.match(harnessCheck(loose.gatewayText).reasons.join("\n"), /GAS_UNGOVERNED_TOOLS=refuse/);
});

test("installer_keys has the terminal's settings, so a re-run writes them again rather than keeping the last ones", { skip }, () => {
  const keys = sh("installer_keys").split("\n");
  for (const k of ["HARNESS_TTY", "GAS_UNGOVERNED_TOOLS", "HARNESS_ARGV", "GATEWAY_CHANNEL", "GAS_HARNESS_LAUNCH"]) assert.ok(keys.includes(k), k);
  const text = generated({ harness: "vm", harnessArgv: JSON.stringify(["/harness/bin/claude"]), harnessLaunch: '{"version":1,"tools":[]}' }).gatewayText;
  assert.match(text, /^GAS_HARNESS_LAUNCH=/m);
  // Kept, the upgrade's plan would list the launch record it writes again as dropped.
  assert.ok(!kept(text).some((kv) => /^(HARNESS_TTY|GAS_UNGOVERNED_TOOLS|GAS_HARNESS_LAUNCH)=/.test(kv)), "not kept from the installer's own lines");
  const marked = `${text}GAS_UNGOVERNED_TOOLS=refuse\n`;
  assert.ok(kept(marked).includes("GAS_UNGOVERNED_TOOLS=refuse"), "an --env line below the mark is kept");
});

const STACK = fileURLToPath(new URL("..", import.meta.url));
const MARK = "# HARNESS_ARGV: the installer default";

/** default_harness_argv's text under these --env settings and this environment. */
function defaultArgvText(extra = [], env = {}) {
  const r = spawnSync("bash", ["-c", `set -euo pipefail; . ${q(SERVICE_ENV)}; EXTRA_ENV=(${extra.map(q).join(" ")}); default_harness_argv ${q(STACK)}`], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
}
const defaultArgv = (extra, env) => JSON.parse(defaultArgvText(extra, env));
/** The launch record default_harness makes with that argv. */
function defaultLaunchText(extra = [], env = {}) {
  const r = spawnSync("bash", ["-c", `set -euo pipefail; . ${q(SERVICE_ENV)}; EXTRA_ENV=(${extra.map(q).join(" ")}); default_harness ${q(STACK)} | sed -n 2p`], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim();
}
const flag = (argv, name) => argv[argv.indexOf(name) + 1].split(",");

test("the default harness is made with the installer's NODE, whatever node sudo's PATH finds", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-path-node-"));
  writeFileSync(join(dir, "node"), "#!/bin/sh\necho 'not the installer node' >&2\nexit 1\n", { mode: 0o755 });
  try {
    const env = { PATH: `${dir}:${process.env.PATH}` };
    const r = spawnSync("bash", ["-c", `set -euo pipefail; . ${q(SERVICE_ENV)}; EXTRA_ENV=(); default_harness_argv ${q(STACK)}`], {
      encoding: "utf8",
      env: { ...process.env, ...env, NODE: "" },
    });
    assert.notEqual(r.status, 0, "without NODE, the node on PATH makes it, and this one fails");
    assert.deepEqual(defaultArgv([], { ...env, NODE: process.execPath }), defaultArgv(), "with NODE, the same argv as with Node on PATH");
    const named = join(dir, "versioned");
    mkdirSync(named);
    symlinkSync(process.execPath, join(named, "node22"));
    writeFileSync(join(named, "node"), "#!/bin/sh\necho 'not the installer node either' >&2\nexit 1\n", { mode: 0o755 });
    assert.deepEqual(defaultArgv([], { ...env, NODE: join(named, "node22") }), defaultArgv(), "NODE itself, under another name, beside another node");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("without --harness-argv, --harness vm starts Claude Code's own interface from the harness drive, on a terminal, with GAS's tool lists", { skip }, () => {
  const argv = defaultArgv();
  assert.equal(argv[0], "/harness/bin/claude");
  assert.ok(!argv.includes("-p") && !argv.includes("--print"), "not a -p run");
  assert.equal(argv[argv.indexOf("--permission-mode") + 1], "default", "never bypassPermissions");
  assert.ok(argv.includes("--strict-mcp-config"), "the gateway's server is its only one");
  assert.equal(argv[argv.indexOf("--tools") + 1], HARNESS_TODO_TOOLS.join(","), "the terminal opens what a launch opens: the bookkeeping tools by default");
  const bare = defaultArgv(["GAS_HARNESS_TOOLS=none", "GAS_HARNESS_PROMPT=minimal"]);
  assert.ok(bare.includes("--bare") && bare.includes("--strict-mcp-config"), "--env GAS_HARNESS_TOOLS=none with GAS_HARNESS_PROMPT=minimal: --bare, and still only the gateway's server");
  assert.equal(argv[argv.indexOf("--mcp-config") + 1], "/home/harness/.mcp.json");
  assert.ok(flag(argv, "--allowedTools").includes("mcp__axis__run"));
  assert.ok(flag(argv, "--allowedTools").includes("mcp__axis__read"), "the gateway's file tools, on by default");
  assert.ok(!flag(argv, "--allowedTools").includes("mcp__axis__delegate"));
  for (const t of ["Bash", "Read", "Write", "Task", "WebFetch"]) assert.ok(flag(argv, "--disallowedTools").includes(t), t);
  assert.ok(!flag(defaultArgv(["GAS_FILE_TOOLS=off"]), "--allowedTools").includes("mcp__axis__read"), "--env GAS_FILE_TOOLS=off: as the gateway serves");
  assert.ok(flag(defaultArgv(["GAS_DELEGATE=on"]), "--allowedTools").includes("mcp__axis__delegate"), "--env GAS_DELEGATE=on");
  for (const t of ["mcp__axis__release", "mcp__axis__adopt", "mcp__axis__restore"]) {
    assert.ok(flag(argv, "--allowedTools").includes(t), `staging on by default: ${t}`);
    assert.ok(!flag(defaultArgv(["GAS_TURN_STAGING=off"]), "--allowedTools").includes(t), `--env GAS_TURN_STAGING=off: ${t}`);
  }
  assert.deepEqual(defaultArgv([], { AXIS_ALLOWED_TOOLS: "Bash", AXIS_DISALLOWED_TOOLS: "" }), argv, "the installer's own environment does not choose the tools");

  const prompt = argv[argv.indexOf("--system-prompt") + 1];
  assert.ok(argv.includes("--system-prompt") && prompt.includes("'"), "GAS's prompt, apostrophes and all, once parsed");

  const text = defaultArgvText();
  assert.ok(!text.includes("'") && text.includes("\\u0027"), "each apostrophe written as \\u0027");
  const r = spawnSync("bash", ["-c", `. ${q(SERVICE_ENV)}; harness_argv_refusal "$1"`, "_", text], { encoding: "utf8" });
  assert.equal(r.stdout.trim(), "", "written single-quoted as it stands");
  const launch = defaultLaunchText();
  assert.deepEqual(JSON.parse(launch).tools, [...HARNESS_TODO_TOOLS], "the default opens Claude Code's todo list, and says so");
  assert.equal(JSON.parse(launch).prompt.mode, "gas", "and GAS's prompt");
  assert.ok(!launch.includes("'"));
  const toolless = JSON.parse(defaultLaunchText(["GAS_HARNESS_TOOLS=none"]));
  assert.deepEqual([toolless.tools, toolless.prompt.mode], [[], "gas"], "--env GAS_HARNESS_TOOLS=none: no tool, and GAS's prompt still on the record");
  assert.equal(defaultLaunchText(["GAS_HARNESS_TOOLS=none", "GAS_HARNESS_PROMPT=minimal"]), "", "with --env GAS_HARNESS_PROMPT=minimal too, the launch opens nothing");
  const minimal = defaultArgv(["GAS_HARNESS_PROMPT=minimal"]);
  assert.ok(!minimal[minimal.indexOf("--system-prompt") + 1].includes("GAS"), "--env GAS_HARNESS_PROMPT=minimal: as the gateway reads it");
  assert.equal(
    defaultLaunchText([], { GAS_HARNESS_TOOLS: "planning", GAS_HARNESS_PROMPT: "native", GAS_PROJECT_MEMORY: "on", GAS_REGISTRY_HOP: "on", GAS_SKILLS: "on", GAS_SKILLS_DIR: "/opt/gas/skills" }),
    launch,
    "nor does the installer's own environment choose the record",
  );
  const { gateway, gatewayText } = generated({ harness: "vm", harnessArgv: text, harnessArgvDefault: 1, harnessLaunch: launch });
  assert.equal(gateway.HARNESS_ARGV, text);
  assert.deepEqual([gateway.HARNESS_TTY, gateway.GAS_UNGOVERNED_TOOLS], ["1", "refuse"]);
  assert.equal(gateway.GAS_HARNESS_LAUNCH, launch);
  const read = harnessLaunchFromEnv(gateway);
  assert.deepEqual([read.version, read.tools, read.prompt.mode], [1, [...HARNESS_TODO_TOOLS], "gas"], "the gateway reads the record the default was made with");
  assert.equal(generated({ harness: "vm", harnessArgv: text, harnessLaunch: `{"version":1,"x":"it's"}` }).gateway.GAS_HARNESS_LAUNCH, undefined, "a record that would end its quotes is not written");
  assert.ok(gatewayText.split("\n").includes(MARK), gatewayText);
  assert.deepEqual(harnessCheck(gatewayText), { code: 0, reasons: [] });
  assert.ok(!generated({ harness: "vm", harnessArgv: text }).gatewayText.includes(MARK), "an argv someone named is not marked");
});

test("REGISTRY_HOP=on: the default harness lists install_packages, GAS's prompt names it, and gateway.env gets the same value", { skip }, () => {
  const off = defaultArgv();
  assert.ok(!flag(off, "--allowedTools").includes("mcp__axis__install_packages"), "off, the default: not offered");
  assert.ok(!off[off.indexOf("--system-prompt") + 1].includes("install_packages"));
  const on = defaultArgv([], { REGISTRY_HOP: "on" });
  assert.ok(flag(on, "--allowedTools").includes("mcp__axis__install_packages"));
  assert.ok(on[on.indexOf("--system-prompt") + 1].includes("mcp__axis__install_packages"), "the prompt tells the model to install with it");
  assert.deepEqual(defaultArgv([], { REGISTRY_HOP: "off" }), off);
  const record = JSON.parse(defaultLaunchText([], { REGISTRY_HOP: "on" }));
  assert.deepEqual(record.work_pin, { reason: "not_a_repository" }, "the plan pins no work of the installer's: it runs in an empty directory");
  assert.deepEqual(defaultArgv([], { REGISTRY_HOP: "on", GAS_REGISTRY_HOP: "off" }), on, "the installer's own environment does not choose it");

  assert.equal(generated({ registryHop: "on" }).gateway.GAS_REGISTRY_HOP, "on");
  assert.equal(generated({ registryHop: "off" }).gateway.GAS_REGISTRY_HOP, "off");
  assert.equal(generated().gateway.GAS_REGISTRY_HOP, undefined);
  assert.equal(generated({ registryHop: "on", extra: ["GAS_REGISTRY_HOP=off"] }).gateway.GAS_REGISTRY_HOP, "off", "an --env line, below the installer's, wins");
  assert.ok(sh("installer_keys").split("\n").includes("GAS_REGISTRY_HOP"), "the installer's own line: a re-run writes it again rather than keeping the old one");
});

test("choose_harness_argv: --harness-argv, else the last install's own argv, else the default, which a re-run makes again", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "service-env-argv-"));
  try {
    const file = join(dir, "gateway.env");
    const choose = (given, extra = []) => {
      const r = spawnSync("bash", ["-c", `set -euo pipefail; . ${q(SERVICE_ENV)}; EXTRA_ENV=(${extra.map(q).join(" ")}); HARNESS_ARGV=${q(given)}; choose_harness_argv ${q(STACK)} ${q(file)}; printf '%s\\n%s\\n%s' "$HARNESS_ARGV_DEFAULT" "$HARNESS_ARGV" "$HARNESS_LAUNCH"`], { encoding: "utf8" });
      assert.equal(r.status, 0, r.stderr);
      const [isDefault, argv, launch] = r.stdout.split("\n");
      return { isDefault, argv, launch };
    };
    const dflt = defaultArgvText();
    const dfltLaunch = defaultLaunchText();
    const named = JSON.stringify(["/harness/bin/node", "-e", "1"]);
    const namedLaunch = JSON.stringify({ version: 1, tools: [] });

    assert.deepEqual(choose(named), { isDefault: "0", argv: named, launch: "" }, "no gateway.env: --harness-argv, whose record the installer does not know");
    assert.deepEqual(choose(""), { isDefault: "1", argv: dflt, launch: dfltLaunch }, "no gateway.env, no --harness-argv: the default, with its record");

    writeFileSync(file, generated({ harness: "vm", harnessArgv: named, harnessLaunch: namedLaunch }).gatewayText);
    assert.deepEqual(choose(""), { isDefault: "0", argv: named, launch: namedLaunch }, "a re-run keeps the argv the last install was given, and its record");
    const other = JSON.stringify(["/harness/bin/claude", "-p", "x"]);
    assert.deepEqual(choose(other), { isDefault: "0", argv: other, launch: "" }, "--harness-argv replaces it");

    const older = JSON.stringify(["/harness/bin/claude", "-p", "an older default"]);
    writeFileSync(file, generated({ harness: "vm", harnessArgv: older, harnessArgvDefault: 1, harnessLaunch: namedLaunch }).gatewayText);
    assert.deepEqual(choose(""), { isDefault: "1", argv: dflt, launch: dfltLaunch }, "a default the last install wrote becomes today's default, and its record");

    writeFileSync(file, generated({ harness: "host" }).gatewayText);
    assert.deepEqual(choose(""), { isDefault: "1", argv: dflt, launch: dfltLaunch }, "from host to vm: the default");

    const bare = ["GAS_HARNESS_TOOLS=none", "GAS_HARNESS_PROMPT=minimal"];
    const none = choose("", bare);
    assert.deepEqual(none, { isDefault: "1", argv: defaultArgvText(bare), launch: "" }, "a default that opens nothing has no record, not its argv as one");
    const { gateway } = generated({ harness: "vm", harnessArgv: none.argv, harnessArgvDefault: 1, harnessLaunch: none.launch, extra: bare });
    assert.equal(gateway.GAS_HARNESS_LAUNCH, undefined);
    assert.equal(harnessLaunchFromEnv(gateway), null);

    writeFileSync(file, `HARNESS_IN_VM=1\nGAS_HARNESS_LAUNCH='${namedLaunch}'\n`);
    assert.deepEqual(choose("", bare), none, "a record left without its argv does not go with the default");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("--env GAS_HARNESS_TOOLS=planning is refused without the gateway's planning, whose permission tool the launch asks", { skip }, () => {
  const refusal = (extra) => {
    const r = spawnSync("bash", ["-c", `set -euo pipefail; . ${q(SERVICE_ENV)}; EXTRA_ENV=(${extra.map(q).join(" ")}); extra_env_refusal`], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  assert.match(refusal(["GAS_HARNESS_TOOLS=planning"]), /needs --env GAS_PLANNING=on or GAS_PLAN_FIRST=on/);
  assert.match(refusal(["GAS_HARNESS_TOOLS=planning", "GAS_PLANNING=on", "GAS_PLANNING=off"]), /needs/, "the last --env wins");
  assert.match(refusal(["GAS_HARNESS_TOOLS='planning'"]), /needs/, "a kept line in quotes, as systemd reads it");
  for (const ok of [[], ["GAS_HARNESS_TOOLS=none"], ["GAS_HARNESS_TOOLS=planning", "GAS_PLANNING=on"], ["GAS_HARNESS_TOOLS=planning", "GAS_PLAN_FIRST=on"], ["GAS_PLANNING=on"], ["GAS_HARNESS_TOOLS=planning", "GAS_PLANNING='on'"], ['GAS_HARNESS_TOOLS="planning"', 'GAS_PLAN_FIRST="on"']]) {
    assert.equal(refusal(ok), "", ok.join(" "));
  }
  const { gateway } = generated({ harness: "vm", harnessArgv: defaultArgvText(["GAS_HARNESS_TOOLS=planning", "GAS_PLANNING=on"]), extra: ["GAS_HARNESS_TOOLS=planning", "GAS_PLANNING=on"] });
  assert.ok(JSON.parse(gateway.HARNESS_ARGV).includes("mcp__axis__permission"), "the launch that asks the permission tool");
  assert.equal(gateway.GAS_PLANNING, "on", "goes with the gateway that serves it");
});

test("--env GAS_DEVELOPER_SKILLS is on or off; on, and only on, gives the session microVM helper backend.developer_skills", { skip }, () => {
  const run = (extra, fn) => {
    const r = spawnSync("bash", ["-c", `set -euo pipefail; . ${q(SERVICE_ENV)}; EXTRA_ENV=(${extra.map(q).join(" ")}); ${fn}`], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  for (const bad of ["yes", "1", "true", "ON"]) {
    assert.match(run([`GAS_DEVELOPER_SKILLS=${bad}`], "extra_env_refusal"), /GAS_DEVELOPER_SKILLS is on or off, not /, bad);
  }
  assert.match(run(["GAS_DEVELOPER_SKILLS=on", "GAS_DEVELOPER_SKILLS=maybe"], "extra_env_refusal"), /not maybe/, "the last --env wins");
  for (const ok of [[], ["GAS_DEVELOPER_SKILLS=on"], ["GAS_DEVELOPER_SKILLS=off"], ["GAS_DEVELOPER_SKILLS='on'"], ['GAS_DEVELOPER_SKILLS="off"']]) {
    assert.equal(run(ok, "extra_env_refusal").trim(), "", ok.join(" "));
  }

  const backend = (extra) => {
    const line = run(extra, "helper_developer_skills_json");
    return JSON.parse(`{"backend": {${line} "kind": "firecracker"}}`).backend;
  };
  assert.equal(backend(["GAS_DEVELOPER_SKILLS=on"]).developer_skills, true);
  assert.equal(backend(["GAS_DEVELOPER_SKILLS='on'"]).developer_skills, true, "a kept line in quotes, as systemd reads it");
  for (const off of [[], ["GAS_DEVELOPER_SKILLS=off"], ["GAS_DEVELOPER_SKILLS=on", "GAS_DEVELOPER_SKILLS=off"], ["GAS_DEVELOPER_SKILLS=yes"]]) {
    assert.equal(backend(off).developer_skills, undefined, off.join(" "));
  }
});

test("developer skills: a kept value uses the same mode for the helper and installed gateway", { skip }, () => {
  for (const [saved, mode] of [
    ["GAS_DEVELOPER_SKILLS= on \t", "on"],
    ["GAS_DEVELOPER_SKILLS=  ' on '  ", "on"],
    [" \tGAS_DEVELOPER_SKILLS \t= on ", "on"],
    ["GAS_DEVELOPER_SKILLS=on\n GAS_DEVELOPER_SKILLS = off ", "off"],
    [" GAS_DEVELOPER_SKILLS = off \nGAS_DEVELOPER_SKILLS=on", "on"],
    ['GAS_DEVELOPER_SKILLS=" off "', "off"],
    ['GAS_DEVELOPER_SKILLS=""', "off"],
    ["GAS_DEVELOPER_SKILLS=", "off"],
  ]) {
    const extra = kept(`${saved}\n GAS_PROFILE = dev\n`);
    assert.equal(extra.length, 1, saved);
    assert.match(extra[0], /^GAS_DEVELOPER_SKILLS=/, saved);
    const useSaved = `EXTRA_ENV=(${extra.map(q).join(" ")})`;
    assert.equal(sh(`${useSaved}; extra_env_refusal`), "", saved);
    const helper = sh(`${useSaved}; helper_developer_skills_json`);
    assert.equal(JSON.parse(`{${helper} "kind": "firecracker"}`).developer_skills, mode === "on" ? true : undefined, saved);
    assert.equal(generated({ extra }).gateway.GAS_DEVELOPER_SKILLS, mode, saved);
  }
});

test("developer skills: a retained VM launch cannot lose helper support during upgrade", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "service-env-developer-skills-"));
  try {
    const file = join(dir, "gateway.env");
    const argv = JSON.stringify(["/harness/bin/claude"]);
    const launch = JSON.stringify({ version: 1, developer_skills: { state: "loaded", digest: `sha256:${"a".repeat(64)}`, root: "/skills/.developer" } });
    writeFileSync(file, ` \tHARNESS_ARGV \t= '${argv}' \n  GAS_HARNESS_LAUNCH = '${launch}' \t\n`);
    const [harnessArgv, harnessLaunch] = sh(
      `choose_harness_argv ${q(STACK)} ${q(file)}; printf '%s\\n%s\\n' "$HARNESS_ARGV" "$HARNESS_LAUNCH"`,
    ).split("\n");
    assert.equal(harnessArgv, argv);
    assert.equal(harnessLaunch, launch);
    for (const profile of ["production", "dev"]) {
      const { gatewayText } = generated({ profile, harness: "vm", harnessArgv, harnessLaunch });
      assert.deepEqual(harnessCheck(gatewayText, "--helper-developer-skills=on"), { code: 0, reasons: [] }, profile);
      const disabled = harnessCheck(gatewayText, "--helper-developer-skills=off");
      assert.equal(disabled.code, 1, profile);
      assert.match(disabled.reasons.join("\n"), /launch lists developer skills.*--harness-argv/, profile);
    }
    const replacement = generated({ harness: "vm", harnessArgv }).gatewayText;
    assert.deepEqual(harnessCheck(replacement, "--helper-developer-skills=off"), { code: 0, reasons: [] });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the desk-users file keeps one account per line, and a bad line or a symlink fails", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "desk-users-"));
  const file = join(dir, "desk-users");
  try {
    assert.equal(sh(`desk_users_in ${q(join(dir, "missing"))}`), "");
    assert.equal(sh(`write_desk_users ${q(file)} alice bob alice; desk_users_in ${q(file)}`), "alice\nbob\n");
    const bad = spawnSync("bash", ["-c", `set -euo pipefail\n. ${q(SERVICE_ENV)}\nwrite_desk_users ${q(file)} 'alice bob'`], { encoding: "utf8" });
    assert.notEqual(bad.status, 0);
    assert.match(bad.stderr, /not a desk user name/);
    assert.equal(sh(`desk_users_in ${q(file)}`), "alice\nbob\n", "a refused write leaves the file");
    const link = join(dir, "linked");
    spawnSync("bash", ["-c", `ln -s ${q(file)} ${q(link)}`], { encoding: "utf8" });
    const linked = spawnSync("bash", ["-c", `set -euo pipefail\n. ${q(SERVICE_ENV)}\ndesk_users_in ${q(link)}`], { encoding: "utf8" });
    assert.notEqual(linked.status, 0);
    assert.match(linked.stderr, /symlink/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the probe expects gas-approver in gas-session only when the approver unit serves that group its requester socket", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "approver-unit-"));
  const unit = join(dir, "gas-approver.service");
  const SOCKET = "Environment=APPROVER_REQUESTER_SOCKET=/run/gas-approver/requester.sock";
  const probe = readFileSync(fileURLToPath(new URL("../platforms/halo/probe_service_accounts.sh", import.meta.url)), "utf8");
  const groupCheck = probe.match(/^members\(\)\{.*\nexpect_group\(\)\{.*\n.*; \}$/m)?.[0];
  assert.ok(groupCheck, "the probe's members and expect_group");
  const lookup = probe.match(/^mapfile -t session_also < <\(approver_requester_member .*\\\n.*\)$/m)?.[0];
  assert.ok(lookup, "the probe's gas-session lookup");
  assert.equal((probe.match(/expect_group gas-session gas \$\{session_also\[@\]\+"\$\{session_also\[@\]\}"\} /g) || []).length, 2, "both gas-session checks add only that");
  // The probe's own lines, on this unit and a gas-session (gid 963) that holds `held`.
  const check = (lines, held, gid = "963") => {
    if (lines) writeFileSync(unit, ["[Service]", ...lines, "ExecStart=/opt/gas/bin/node approver.mjs", ""].join("\n"));
    else rmSync(unit, { force: true });
    return sh(`ok(){ echo "PASS $*"; }; bad(){ echo "FAIL $*"; }
getent(){ [ "$2" = gas-session ] && echo "gas-session:x:${gid}:${held}"; }
${groupCheck}
${lookup.replace("/etc/systemd/system/gas-approver.service", q(unit))}
expect_group gas-session gas \${session_also[@]+"\${session_also[@]}"} alice`).trim();
  };
  const GID = "Environment=APPROVER_REQUESTER_GID=963";
  const withApprover = "gas,gas-approver,alice";
  try {
    assert.match(check([SOCKET, GID], withApprover), /^PASS /, "both lines install_approver.sh writes, with gas-session's gid");
    assert.match(check([GID], withApprover), /^FAIL /, "no requester socket");
    assert.match(check([SOCKET], withApprover), /^FAIL /, "no gid");
    assert.match(check([SOCKET, "Environment=APPROVER_REQUESTER_GID=964"], withApprover), /^FAIL /, "another group's gid");
    assert.match(check([SOCKET, "Environment=APPROVER_REQUESTER_GID=9630"], withApprover), /^FAIL /, "a gid that only starts with it");
    assert.match(check([`${SOCKET}.old`, GID], withApprover), /^FAIL /, "another socket");
    assert.match(check(null, withApprover), /^FAIL /, "gas-approver in the group with no approver unit");
    assert.match(check([SOCKET, "Environment=APPROVER_REQUESTER_GID="], withApprover, ""), /^FAIL /, "no gas-session gid");
    assert.match(check(null, "gas,alice"), /^PASS /, "no approver: gas and the desk users");
    assert.match(check([SOCKET, GID], "gas,gas-approver,alice,mallory"), /^FAIL /, "anyone else still fails");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("--harness vm without an argv, or with one that is not a JSON array of strings, is refused by the gateway's own check", { skip }, () => {
  assert.deepEqual(harnessCheck(generated({ harness: "vm" }).gatewayText), {
    code: 1,
    reasons: ["HARNESS_IN_VM=1 needs HARNESS_ARGV, the harness the session VM starts"],
  });
  for (const bad of ['{"argv": "claude"}', "[1, 2]", "[]", "claude -p hi"]) {
    assert.deepEqual(harnessCheck(generated({ harness: "vm", harnessArgv: bad }).gatewayText), {
      code: 1,
      reasons: ["HARNESS_ARGV must be a JSON array of strings"],
    }, bad);
  }
});

test("--harness-argv cannot hold what would end its single-quoted value or its line", { skip }, () => {
  const refusal = (argv) => {
    const r = spawnSync("bash", ["-c", `. ${q(SERVICE_ENV)}; harness_argv_refusal "$1"`, "_", argv], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  assert.equal(refusal(GUEST_ARGV), "");
  assert.match(refusal(`["claude", "-p", "it's"]`), /no single quotes/);
  assert.match(refusal(`["claude",\n"-p"]`), /no newlines/);
  assert.match(refusal(`["claude"]\r`), /no newlines/);
});

test("--env cannot move the gateway's channel or turn it off; only --harness chooses them", { skip }, () => {
  const { gateway, gatewayText } = generated({
    harness: "vm",
    harnessArgv: GUEST_ARGV,
    extra: ["GATEWAY_CHANNEL=0", "AXIS_CHANNEL_DIR=/tmp/elsewhere", "AXIS_CHANNEL_HTTP_SOCK=/tmp/http.sock", "GATEWAY_CHANNEL_GID=0", "GAS_HARNESS_TOOLS=none"],
  });
  assert.deepEqual(
    [gateway.GATEWAY_CHANNEL, gateway.AXIS_CHANNEL_DIR, gateway.AXIS_CHANNEL_HTTP_SOCK, gateway.GATEWAY_CHANNEL_GID],
    ["1", "/run/gas-channel/private", "/run/gas-channel/http.sock", "961"],
  );
  assert.equal(gateway.GAS_HARNESS_TOOLS, "none");
  assert.deepEqual(harnessCheck(gatewayText), { code: 0, reasons: [] });
});

test("the gateway is told who serves the selector's port, and the installer owns the line", { skip }, () => {
  assert.equal(generated({ selectorUid: "999" }).gateway.AXIS_SELECTOR_UID, "999");
  assert.equal(generated({ selectorUid: "" }).gateway.AXIS_SELECTOR_UID, undefined);
  assert.match(sh("installer_keys"), /^AXIS_SELECTOR_UID$/m);
});

test("the selector's answers are not taken from a uid with no account, GAS's accounts, a desk user or a login account", { skip }, () => {
  const why = (uid, passwd = "") =>
    sh(`getent(){ [ -z ${q(passwd)} ] || echo ${q(passwd)}; }
DESK_USERS=(alice)
selector_uid_refusal ${q(uid)}`).trim();
  assert.equal(why("999", "lemonade:x:999:999::/var/lib/lemonade:/usr/sbin/nologin"), "");
  assert.equal(why("0", "root:x:0:0::/root:/bin/bash"), "");
  assert.equal(why("777"), "uid 777, which has no account");
  assert.match(why("990", "gas:x:990:990::/var/lib/gas:/usr/sbin/nologin"), /GAS's own accounts/);
  assert.match(why("991", "gas-broker:x:991:991::/:/usr/sbin/nologin"), /GAS's own accounts/);
  assert.match(why("998", "alice:x:998:998::/home/alice:/bin/bash"), /a desk user/);
  assert.match(why("60000", "someone:x:60000:60000::/home/someone:/bin/bash"), /a login account/);
  assert.match(why("lemonade"), /not a uid/);
});

test("listener_uids reads the port's listeners as the gateway does, root's too", { skip }, async () => {
  const { createServer } = await import("node:net");
  const server = createServer();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const port = server.address().port;
    const r = spawnSync("bash", ["-c", `set -euo pipefail
. ${q(SERVICE_ENV)}
NODE=${q(process.execPath)} STACK=${q(fileURLToPath(new URL("..", import.meta.url)))}
listener_uids ${port}; echo end; listener_uids 1`], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, `${process.getuid()}\nend\n`);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test("the installer pins the account listening on the selector's port, and refuses what it must not trust", { skip }, () => {
  const installer = readFileSync(fileURLToPath(new URL("../platforms/halo/install_service_accounts.sh", import.meta.url)), "utf8");
  const start = installer.indexOf("# The gateway takes the LLM selector's answers only from");
  const end = installer.indexOf("\nfi\n", installer.indexOf('why="$(selector_uid_refusal'));
  assert.ok(start > 0 && end > start, "the installer's selector block");
  const block = installer.slice(start, end + 4);
  const run = ({ listening = "", extra = [], profile = "production" }) =>
    spawnSync(
      "bash",
      [
        "-c",
        `set -euo pipefail
. ${q(SERVICE_ENV)}
NODE=${q(process.execPath)}
die(){ echo "$1" >&2; exit 1; }
listener_uids(){ [ ${q(listening)} != unreadable ] || return 1; local u; for u in ${listening}; do echo "$u"; done; }
getent(){ case "$2" in 999) echo "lemonade:x:999:999::/:/usr/sbin/nologin" ;; 60000) echo "test:x:60000:60000::/home/test:/bin/bash" ;; esac; }
declare -A FROM=()
PROFILE=${q(profile)} DESK_USERS=(test) EXTRA_ENV=(${extra.map(q).join(" ")})
${block}
echo "\${SELECTOR_PORT:-none} \${SELECTOR_UID:-none} \${FROM[SELECTOR_UID]:-}"`,
      ],
      { encoding: "utf8" },
    );
  const ok = (args) => {
    const r = run(args);
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  const refused = (args, pattern) => {
    const r = run(args);
    assert.equal(r.status, 1, r.stdout);
    assert.match(r.stderr, pattern);
  };
  assert.equal(ok({ listening: "999" }), "13305 999 listening");
  assert.equal(ok({ listening: "999", extra: ["AXIS_SELECTOR_UID=999"] }), "13305 999 env");
  assert.equal(ok({ listening: "999", extra: ['AXIS_SELECTOR_UID=" 999 "'] }), "13305 999 env");
  assert.equal(ok({ extra: ["AXIS_SELECTOR_UID=999"] }), "13305 999 env", "given, with Lemonade stopped");
  assert.equal(ok({ extra: ['LEMONADE_PORT=" 8000 "', 'GAS_SELECTOR=" llm "'], profile: "dev" }), "8000 none", "dev llm with nothing listening");
  assert.equal(ok({ listening: "999", extra: ["AXIS_SELECTOR_URL='http://localhost:9000'"] }), "9000 999 listening");
  assert.equal(ok({ listening: "999", extra: ["GAS_SELECTOR='  '"] }), "13305 999 listening", "blank uses the production default");
  assert.equal(ok({ extra: ["GAS_SELECTOR=laya"] }), "none none", "production LAYA needs no listener");
  // A dev install whose gateway does not ask the llm selector checks nothing,
  // so Lemonade under the developer's own account (run_lemonade.sh) is fine.
  assert.equal(ok({ listening: "60000", profile: "dev" }), "none none");
  assert.equal(ok({ listening: "60000", extra: ["AXIS_SELECTOR_UID=60000"], profile: "dev" }), "none none");
  assert.equal(ok({ listening: "60000", extra: ["GAS_SELECTOR=keyword"], profile: "dev" }), "none none");
  refused({ listening: "60000", extra: ["GAS_SELECTOR=llm"], profile: "dev" }, /uid 60000 \(test\), a desk user/);
  refused({ listening: "999", extra: ["AXIS_SELECTOR_URL=https://localhost:9000"] }, /selector's URL must use http/);
  refused({}, /nothing listens on the selector's port 13305/);
  refused({ listening: "60000" }, /uid 60000 \(test\), a desk user/);
  refused({ listening: "999 60000" }, /more than one account/);
  refused({ listening: "60000", extra: ["AXIS_SELECTOR_UID=999"] }, /held by uid 60000, not --env AXIS_SELECTOR_UID=999/);
  refused({ extra: ["AXIS_SELECTOR_UID=lemonade"] }, /not a uid/);
  refused({ extra: ["AXIS_SELECTOR_UID=777"] }, /uid 777, which has no account/);
  refused({ listening: "unreadable" }, /cannot read who listens on the selector's port 13305/);
  // An empty value would be written after the installer's line and win.
  for (const profile of ["production", "dev"]) {
    refused({ listening: "999", extra: ["AXIS_SELECTOR_UID="], profile }, /--env AXIS_SELECTOR_UID= is empty/);
    refused({ listening: "999", extra: ["AXIS_SELECTOR_UID=999", "AXIS_SELECTOR_UID="], profile }, /is empty/);
    refused({ listening: "999", extra: ["AXIS_SELECTOR_UID='  '"], profile }, /is empty/);
  }
  assert.equal(ok({ listening: "999", extra: ["AXIS_SELECTOR_UID=", "AXIS_SELECTOR_UID=999"] }), "13305 999 env", "a later value wins");
});
