// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// install.sh on a desk with the protected services: it prints the door's
// command only when they can start a session, and otherwise says what is not
// ready (installed_desk.sh).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const HELPER = fileURLToPath(new URL("./installed_desk.sh", import.meta.url));
const skip = process.platform === "win32" ? "the installed services are Linux" : false;

/**
 * A desk: unit files and their states, /opt/gas, a door socket unless
 * `door: false`, and what the door's `status` answers (`answer`: its exit
 * status and output, from a stand-in /opt/gas/bin/node). Returns the lines
 * reported and the arguments the stand-in was run with.
 */
async function desk(t, { units, opt = true, door = true, answer = { rc: 0, out: "the session has not started" } }) {
  const root = mkdtempSync(join(tmpdir(), "gas-desk-"));
  const unitDir = join(root, "units");
  const bin = join(root, "bin");
  const optDir = join(root, "opt");
  const sock = join(root, "door.sock");
  mkdirSync(unitDir);
  mkdirSync(bin);
  for (const name of Object.keys(units)) writeFileSync(join(unitDir, `${name}.service`), "");
  writeFileSync(join(root, "states"), Object.entries(units).map(([n, s]) => `${n}.service ${s}\n`).join(""));
  writeFileSync(
    join(bin, "systemctl"),
    `#!/bin/bash\n[ "$1" = is-active ] || exit 2\nunit="\${@: -1}"\n` +
      `state="$(awk -v u="$unit" '$1==u{print $2}' "${join(root, "states")}")"\n` +
      `[ "$2" = --quiet ] || echo "\${state:-inactive}"\n[ "$state" = active ]\n`,
  );
  chmodSync(join(bin, "systemctl"), 0o755);
  const ran = join(root, "ran");
  if (opt) {
    mkdirSync(join(optDir, "bin"), { recursive: true });
    mkdirSync(join(optDir, "stack", "scripts"), { recursive: true });
    writeFileSync(
      join(optDir, "bin", "node"),
      `#!/bin/sh\nprintf '%s\\n' "$@" > "${ran}"\nprintf '%s\\n' ${JSON.stringify(answer.out)}\nexit ${answer.rc}\n`,
    );
    chmodSync(join(optDir, "bin", "node"), 0o755);
    writeFileSync(join(optDir, "stack", "scripts", "session_door.mjs"), "");
  }
  let server = null;
  if (door) {
    server = createServer();
    await new Promise((resolve) => server.listen(sock, resolve));
  }
  t.after(() => {
    server?.close();
    rmSync(root, { recursive: true, force: true });
  });
  const r = spawnSync("/bin/bash", ["-c", `. "${HELPER}" && installed_desk_unready "$@"`, "_", unitDir, optDir, sock], {
    encoding: "utf8",
    env: { ...process.env, PATH: `${bin}:/usr/bin:/bin` },
  });
  assert.equal(r.status, 0, r.stderr);
  const args = existsSync(ran) ? readFileSync(ran, "utf8").trim().split("\n") : null;
  return { lines: r.stdout.split("\n").filter(Boolean), args, sock, optDir };
}

const ALL_ACTIVE = { "gas-broker": "active", "gas-sandbox": "active", "gas-gateway": "active", "gas-approver": "active" };

test("every installed unit active, /opt/gas complete and the door answers: nothing is reported", { skip }, async (t) => {
  const { lines, args, sock, optDir } = await desk(t, { units: ALL_ACTIVE });
  assert.deepEqual(lines, []);
  assert.deepEqual(args, [join(optDir, "stack", "scripts", "session_door.mjs"), "status", "--door", sock], "the read-only status, never a start");
});

test("a stopped or failed unit is named with its state; a unit not installed is not", { skip }, async (t) => {
  const { lines } = await desk(t, { units: { ...ALL_ACTIVE, "gas-gateway": "failed", "gas-approver": "inactive" } });
  assert.deepEqual(lines, ["gas-gateway is failed", "gas-approver is inactive"]);
});

test("an install that did not finish /opt/gas is reported", { skip }, async (t) => {
  const { lines } = await desk(t, { units: ALL_ACTIVE, opt: false });
  assert.equal(lines.length, 1);
  assert.match(lines[0], /opt is incomplete: no bin\/node or stack\/scripts\/session_door\.mjs$/);
});

test("no door socket is reported, even with every unit active", { skip }, async (t) => {
  const { lines, args } = await desk(t, { units: ALL_ACTIVE, door: false });
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^no session door at .*door\.sock that .+ can reach$/);
  assert.equal(args, null, "no status asked of a door that is not there");
});

test("a door socket that refuses the connection or this user is reported with what the client said", { skip }, async (t) => {
  for (const out of ["[session-door] /run/gas-session/door.sock: connect ECONNREFUSED", "[session-door] /run/gas-session/door.sock: connect EACCES"]) {
    const { lines } = await desk(t, { units: ALL_ACTIVE, answer: { rc: 2, out } });
    assert.equal(lines.length, 1);
    assert.match(lines[0], /^the session door at .*door\.sock does not answer .+: \[session-door\] .*(ECONNREFUSED|EACCES)$/);
  }
  const { lines } = await desk(t, { units: ALL_ACTIVE, answer: { rc: 1, out: "refused: not_session_user" } });
  assert.match(lines[0], /does not answer .+: refused: not_session_user$/);
});
