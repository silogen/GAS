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

/** broker_env and gateway_env as the installer runs them (set -euo pipefail). */
function generated({ profile = "production", noDc = 0, extra = [], catalog = "", token = "/etc/gas/defenseclaw.token" } = {}) {
  const script = `
set -euo pipefail
. ${q(SERVICE_ENV)}
uid_of(){ echo 990; }
gid_of(){ echo 961; }
PROFILE=${q(profile)} DESK_USER=test OPT=/opt/gas ETC=/etc/gas VAR=/var/lib/gas BROKER=/var/lib/gas-broker AUDIT=/var/lib/gas-audit
TPM_HANDLE=0x81010021 WITNESS_URL=https://witness.example:13470 GW_PORT=13400 NO_DC=${noDc} DC_API_PORT=18970 CRED=0 CRED_PORT=13410
APPROVERS=() EXTRA_ENV=(${extra.map(q).join(" ")})
broker_env
echo ---
gateway_env ${q(catalog)} ${q(token)}
`;
  const r = spawnSync("bash", ["-c", script], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const [broker, gateway] = r.stdout.split("---\n");
  return { broker: envOf(broker), gateway: envOf(gateway), gatewayText: gateway };
}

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
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
