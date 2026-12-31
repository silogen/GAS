// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The installer's DefenseClaw readiness wait (wait_http.sh): /health must
// answer before gas-gateway starts, and a down or crashed policy service
// fails the install.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { authorityFixture } from "../../shared/authority_test_support.js";

const WAIT = fileURLToPath(new URL("./wait_http.sh", import.meta.url));
const INSTALL = fileURLToPath(new URL("./install_service_accounts.sh", import.meta.url));
const GAS = fileURLToPath(new URL("./gas.sh", import.meta.url));
const VERIFY = fileURLToPath(new URL("../../scripts/verify_authority_manifest.mjs", import.meta.url));
const skip = process.platform === "win32" ? "the installed services are Linux" : false;

function waitHttp(url, attempts = 5, live = "") {
  return spawnSync("/bin/bash", [WAIT, url, String(attempts), live], {
    encoding: "utf8",
    env: { ...process.env, PATH: "/usr/bin:/bin" },
  });
}

function listen(handler) {
  return new Promise((resolve) => {
    const server = createServer(handler);
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

function urlOf(server, path = "/health") {
  const { port } = server.address();
  return `http://127.0.0.1:${port}${path}`;
}

test("wait_http succeeds only when /health returns success", { skip }, async (t) => {
  const ok = await listen((req, res) => {
    if (req.url === "/health") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
      return;
    }
    res.writeHead(404);
    res.end();
  });
  try {
    const url = urlOf(ok);
    const probe = spawnSync("/usr/bin/curl", ["-sf", "-m", "2", url], {
      encoding: "utf8",
      env: { PATH: "/usr/bin:/bin" },
    });
    if (probe.status !== 0) {
      t.skip("curl cannot reach 127.0.0.1 from bash in this environment");
      return;
    }
    const r = waitHttp(url, 10);
    assert.equal(r.status, 0, r.stderr || r.stdout);
  } finally {
    ok.close();
  }
});

test("wait_http fails when /health is 503 or nothing answers", { skip }, async () => {
  const down = await listen((_req, res) => {
    res.writeHead(503);
    res.end("down");
  });
  try {
    const r = waitHttp(urlOf(down), 3);
    assert.equal(r.status, 1, "503 is not ready");
  } finally {
    down.close();
  }
  const closed = waitHttp("http://127.0.0.1:1/health", 3);
  assert.equal(closed.status, 1, "a closed port is not ready");
});

test("wait_http fails at once when the policy service is no longer active", { skip }, () => {
  const started = Date.now();
  const r = waitHttp("http://127.0.0.1:1/health", 50, "false");
  assert.equal(r.status, 1);
  assert.ok(Date.now() - started < 1000, `live-check should not wait out the attempts (${Date.now() - started}ms)`);
});

test("the installer waits for DefenseClaw /health before it starts the gateway", { skip }, () => {
  const text = readFileSync(INSTALL, "utf8");
  const startPolicy = text.indexOf("systemctl enable --now gas-policy.service");
  const waitHealth = text.search(/wait_http .*DC_API_PORT\/health/);
  const startGw = text.indexOf("systemctl enable --now gas-gateway.service");
  assert.ok(startPolicy >= 0 && waitHealth >= 0 && startGw >= 0, "policy start, /health wait, and gateway start");
  assert.ok(startPolicy < waitHealth && waitHealth < startGw, "wait sits between gas-policy and gas-gateway");
  assert.match(text, /not_ready gas-policy/);
});

test("the gateway's unit ends the session with a terminal harness and starts a new gateway after it", () => {
  const text = readFileSync(INSTALL, "utf8");
  const unit = text.slice(text.indexOf('cat > "$UNITS/gas-gateway.service" <<EOF'), text.indexOf("systemctl daemon-reload", text.indexOf('cat > "$UNITS/gas-gateway.service"')));
  assert.match(unit, /\[ "\$HARNESS" != vm \] \|\| echo "Environment=GAS_SESSION_ENDS_WITH_HARNESS=on"/);
  assert.match(unit, /^Restart=always$/m, "a clean exit, the session ended with its harness, starts a new gateway");
  assert.doesNotMatch(unit, /^Restart=on-failure$/m);
});

test("gas claude hands start to the client while the gateway is stopping and the door is absent", { skip }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-launcher-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const bin = join(dir, "bin");
  mkdirSync(bin);
  mkdirSync(join(dir, "stack"));
  const wrapper = join(bin, "gas");
  const door = join(dir, "door.sock");
  copyFileSync(GAS, wrapper);
  writeFileSync(join(bin, "node"), '#!/bin/sh\nprintf "client: %s\\n" "$*"\n', { mode: 0o755 });
  writeFileSync(join(bin, "systemctl"), "#!/bin/sh\necho deactivating\nexit 3\n", { mode: 0o755 });
  writeFileSync(join(bin, "id"), '#!/bin/sh\ncase "$1" in -nG) echo "$GROUPS_FOR_TEST";; -un) echo desk-test-user;; esac\n', { mode: 0o755 });
  writeFileSync(join(bin, "getent"), "#!/bin/sh\nexit 2\n", { mode: 0o755 });
  const run = (groups, ...args) => spawnSync("python3", [
    "-c", "import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))",
    "/bin/bash", wrapper, "claude", ...args,
  ], {
    encoding: "utf8", timeout: 5_000,
    env: { ...process.env, PATH: `${bin}:/usr/bin:/bin`, GROUPS_FOR_TEST: groups, GATEWAY_SESSION_DOOR: door },
  });
  for (const args of [["--new-work"], ["--resume", "L-root"]]) {
    const r = run("users gas-session", ...args);
    assert.equal(r.status, 0, r.error ?? (r.stderr || r.stdout));
    assert.ok(r.stdout.includes(`client: ${join(dir, "stack", "scripts", "session_door.mjs")} start --interactive --quiet --door ${door} ${args.join(" ")}`), r.stdout);
  }
  const r = run("users", "--new-work");
  assert.equal(r.status, 2, r.error ?? (r.stderr || r.stdout));
  assert.match(r.stdout, /desk-test-user is not the desk user/);
  assert.doesNotMatch(r.stdout, /client:/);
});

test("the installer checks the new tree against the manifest before it changes anything, for every profile", () => {
  const text = readFileSync(INSTALL, "utf8");
  const verifyAt = text.indexOf('"$STACK/scripts/verify_authority_manifest.mjs"');
  const profileAt = text.indexOf('if [ "$PROFILE" = production ]');
  const accountsAt = text.indexOf('say "accounts"');
  assert.ok(verifyAt > 0, "the pre-check runs verify_authority_manifest.mjs");
  assert.ok(profileAt > verifyAt, "the check is not only the production gateway guard");
  assert.ok(accountsAt > verifyAt, "the check is before any account or file is written");
  assert.match(text, /AXIS_POLICY_DIR="\$HALO_DIR"/);
});

test("in a release the installer checks the packed sandbox-helper and axis-channel before the plan and any change", () => {
  const text = readFileSync(INSTALL, "utf8");
  const verifyAt = text.indexOf('prebuilt_verify "$STACK/../prebuilt"');
  assert.ok(verifyAt > 0, "the installer runs prebuilt_verify");
  assert.match(text.slice(text.lastIndexOf("\nif ", verifyAt), verifyAt), /-d "\$STACK\/\.\.\/prebuilt"/, "in a release, with its SHA256SUMS or without, which prebuilt_verify then refuses");
  assert.match(text.slice(verifyAt, text.indexOf("\n", verifyAt)), /\|\| die /, "a changed file stops the install");
  assert.ok(verifyAt > text.indexOf('HELPER="${HELPER:-'), "after the helper is chosen");
  assert.ok(verifyAt < text.lastIndexOf('if [ "$DRY_RUN" = 1 ]'), "before the plan, so --dry-run refuses too");
  assert.ok(verifyAt < text.indexOf('say "accounts"'), "before any account or file is written");
});

test("--publish-repo without --catalog pins the catalog the gateway runs: the installed one, else its own", () => {
  const text = readFileSync(INSTALL, "utf8");
  const block = text.slice(text.indexOf("# Without --catalog, the catalog the gateway runs"), text.indexOf('CATALOG_TMP="$(mktemp -d'));
  const flag = block.indexOf('publish_src="$CATALOG"');
  const installed = block.indexOf('publish_src="$ETC/catalog.json"');
  const own = block.indexOf("defaultCatalogPath()");
  assert.ok(flag > 0 && installed > flag && own > installed, "--catalog, then the installed catalog, then the gateway's own");
  assert.ok(block.indexOf('-s "$ETC/catalog.json"') < installed, "an installed catalog only if it is there");
  assert.equal((block.match(/\bdie\b/g) || []).length, 2, "refused only when the gateway's own cannot be found or is empty");
  const r = spawnSync(process.execPath, ["--input-type=module", "-e",
    `import { defaultCatalogPath } from ${JSON.stringify(new URL("../../shared/catalog.js", import.meta.url).href)}; console.log(defaultCatalogPath());`], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout.trim(), /catalog[\\/]deskside\.catalog\.json$/, "the production catalog the gateway runs with none installed");
});

test("an installed catalog from before project is refused before --publish-* pins it, with advice that keeps it", { skip }, () => {
  const text = readFileSync(INSTALL, "utf8");
  const fn = (name) => text.match(new RegExp(`^${name}\\(\\)\\{[\\s\\S]*?^\\}$`, "m"))?.[0];
  assert.ok(fn("sign_cmd") && fn("legacy_catalog_advice"), "both are defined");
  const check = text.indexOf('die "$(legacy_catalog_advice "$ETC/catalog.json" "$CRED")"');
  const credKnown = text.indexOf("\n  CRED=0\n");
  assert.ok(credKnown > 0 && check > credKnown, "after the App is known");
  assert.ok(check < text.indexOf('if [ -n "$PUBLISH_REPO$PUBLISH_ID$PUBLISH_REF" ]'), "before the pin, which would load it");
  assert.match(text.slice(text.lastIndexOf("\nif ", check), check), /\[ -z "\$CATALOG" \] && \[ -s "\$ETC\/catalog\.json" \]/, "only the catalog the upgrade keeps");
  const advice = (cred) =>
    spawnSync("/bin/bash", ["-c", `set -euo pipefail; HALO_DIR=/h NODE=node STACK=/s\n${fn("sign_cmd")}\n${fn("legacy_catalog_advice")}\nlegacy_catalog_advice /etc/gas/catalog.json ${cred}`], { encoding: "utf8" });
  for (const cred of [0, 1]) {
    const r = advice(cred);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^\/etc\/gas\/catalog\.json is not a catalog this GAS loads/);
    assert.match(r.stdout, /copy it, add "project" to each row of the copy/);
    assert.match(r.stdout, /AXIS_CATALOG=<copy> node \/s\/scripts\/sign_authority_manifest\.mjs/, "the copy is the file signed");
    assert.match(r.stdout, /re-run with --catalog <copy>/);
    assert.ok(r.stdout.indexOf("--catalog <copy>") < r.stdout.indexOf("interactive|production"), "keeping the catalog is the advice; a shipped one comes after");
  }
  assert.match(advice(1).stdout, /keeps this desk's GitHub App destination; --catalog interactive\|production .* only with --publish-repo, --publish-repository-id and --publish-ref/);
  assert.doesNotMatch(advice(0).stdout, /publish-repo/);
});

test("a catalog without a session block, kept or given, is refused before --publish-* pins it and before any change", { skip }, () => {
  const text = readFileSync(INSTALL, "utf8");
  const start = text.indexOf('session_catalog="${CATALOG:-$ETC/catalog.json}"');
  const end = text.indexOf("\nfi\n", start) + 4;
  assert.ok(start > 0 && end > start);
  assert.ok(end <= text.indexOf('if [ -n "$PUBLISH_REPO$PUBLISH_ID$PUBLISH_REF" ]'), "before the pin");
  assert.ok(end < text.indexOf('say "accounts"'), "before any account or file is written");
  const fn = (name) => text.match(new RegExp(`^${name}\\(\\)\\{[\\s\\S]*?^\\}$`, "m"))[0];
  const dir = mkdtempSync(join(tmpdir(), "install-session-"));
  const stack = fileURLToPath(new URL("../..", import.meta.url)).replace(/\/$/, "");
  try {
    const shipped = JSON.parse(readFileSync(join(stack, "catalog", "deskside.catalog.json"), "utf8"));
    const { session: _session, ...before } = shipped;
    const run = (kept, given = "") => {
      writeFileSync(join(dir, "catalog.json"), JSON.stringify(kept));
      return spawnSync("/bin/bash", ["-c", `set -euo pipefail; HALO_DIR=/h NODE="${process.execPath}" STACK="${stack}" ETC="${dir}" CATALOG="${given}"
die(){ echo "$*" >&2; exit 1; }
${fn("sign_cmd")}
${fn("session_block_advice")}
${text.slice(start, end)}`], { encoding: "utf8" });
    };
    const old = run(before);
    assert.equal(old.status, 1);
    assert.match(old.stderr, /catalog\.json has no "session" block/);
    assert.match(old.stderr, /AXIS_CATALOG=<copy> .*sign_authority_manifest\.mjs/);
    assert.match(old.stderr, /re-run with --catalog <copy>/);
    assert.equal(run(shipped).status, 0);
    const given = join(dir, "given.json");
    writeFileSync(given, JSON.stringify(before));
    assert.equal(run(shipped, given).status, 1, "a given one as well");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("staging, on unless GAS_TURN_STAGING kept or given says off, is refused before any change under a catalog below schema_version 3", () => {
  const text = readFileSync(INSTALL, "utf8");
  const setting = text.indexOf("staging_setting=\"$(extra_env_value GAS_TURN_STAGING | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')\"");
  const check = text.indexOf('if [ "$staging_setting" != off ]; then');
  assert.ok(setting > 0 && check > setting, "the installer checks it, unset or mistyped counting as on");
  assert.ok(setting > text.indexOf('EXTRA_ENV=(${KEPT[@]+"${KEPT[@]}"} ${NEW_ENV[@]+"${NEW_ENV[@]}"})'), "read after the kept settings join the new ones");
  assert.ok(check > text.indexOf('EXTRA_ENV=(${KEPT[@]+"${KEPT[@]}"} ${NEW_ENV[@]+"${NEW_ENV[@]}"})'), "after the kept settings join the new ones");
  assert.ok(check < text.indexOf('say "accounts"'), "before any account or file is written");
  const block = text.slice(check, text.indexOf("\nfi\n", check));
  assert.match(block, /stagingCatalogRefusal\(loadCatalogFile\(process\.argv\[1\] \|\| defaultCatalogPath\(\)\)\)/, "the catalog the gateway would run: the kept or given one, else its own");
  assert.match(block, /keep_pinned "\$kept_catalog"; die "staging \(GAS_TURN_STAGING, on unless --env GAS_TURN_STAGING=off\) needs a catalog at schema_version 3: [^\n]*re-run with --catalog <copy>[^\n]*or keep this catalog with --env GAS_TURN_STAGING=off"/);
});

test("a refusal asking for a signature over the pinned catalog keeps that catalog past the run", { skip }, () => {
  const text = readFileSync(INSTALL, "utf8");
  const keep = text.match(/^keep_pinned\(\)\{[\s\S]*?^\}$/m)?.[0];
  assert.ok(keep, "keep_pinned is defined");
  const run = (named, before = "") =>
    spawnSync("/bin/bash", ["-c", `set -euo pipefail; ${before}
pinned=""
${keep}
umask 077; CATALOG_TMP="$(mktemp -d)"; : > "$CATALOG_TMP/catalog.json"; trap 'rm -rf "$CATALOG_TMP"' EXIT
keep_pinned "${named}"; echo "$CATALOG_TMP"; printf '%s\\n' "$pinned"`], { encoding: "utf8" });
  const failed = run("$CATALOG_TMP/catalog.json", "chmod(){ return 1; }");
  const [failedDir, failedNote] = failed.stdout.split("\n");
  assert.equal(failed.status, 0, "a chmod that fails still lets the refusal be printed");
  assert.equal(failedNote, "", "without saying the catalog is kept");
  assert.ok(!existsSync(failedDir), "and the run still removes it");
  const kept = run("$CATALOG_TMP/catalog.json");
  const [dir, note] = kept.stdout.split("\n");
  assert.equal(kept.status, 0, kept.stderr);
  assert.ok(existsSync(`${dir}/catalog.json`), "the pinned catalog outlives the run");
  assert.equal(statSync(dir).mode & 0o777, 0o755, "the operator who signs can reach it, under umask 077 too");
  assert.equal(statSync(`${dir}/catalog.json`).mode & 0o777, 0o644, "and read it");
  assert.match(note, new RegExp(`kept at ${dir}/catalog\\.json: sign over it`));
  rmSync(dir, { recursive: true, force: true });
  const other = run("/etc/gas/catalog.json");
  const [otherDir, otherNote] = other.stdout.split("\n");
  assert.ok(!existsSync(otherDir), "a refusal naming another catalog leaves nothing behind");
  assert.equal(otherNote, "");
  assert.match(text, /CATALOG_TMP="\$\(mktemp -d \/tmp\/gas-catalog\.XXXXXX\)"/, "made in /tmp, not a TMPDIR the operator may not reach");
  assert.match(text, /keep_pinned "\$kept_catalog"; die "[^\n]*\$\(sign_cmd "\$kept_catalog"\)\$pinned"/, "the schema_version refusal");
  assert.match(text, /keep_pinned "\$authority_catalog"\n\s*die "[^\n]*\$\(sign_cmd "\$authority_catalog"\)\$pinned"/, "the manifest refusal");
});

test("a policy rewritten with its pin is the refusal the installer names", (t) => {
  const f = authorityFixture(t, { version: 1 });
  const run = () =>
    spawnSync(process.execPath, [VERIFY], { encoding: "utf8", env: { ...process.env, ...f.env } });
  const held = run();
  assert.equal(held.status, 0, held.stderr);
  f.tamper(f.policy("axis-policy-readonly"));
  const refused = run();
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /\[authority\] FATAL: envelope\/ReadOnly mismatch/);
});
