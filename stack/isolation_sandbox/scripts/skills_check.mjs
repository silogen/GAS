#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The read-only skills drive, checked against a running sandbox-helper.
//
//   node skills_check.mjs digest <set>
//   node skills_check.mjs check --socket <helper.sock> --set <set> --digest <pin> --policy <base policy.yaml>
//
// `digest` prints the set's pin (README, "Skill set"), computed here rather
// than by the helper. `check` boots a sandbox and injects calls: each that must
// be refused has a twin that must pass, so a refusal is the drive's or the
// policy's doing and not a broken setup.

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { createSessionSandbox } from "../client/isolation_sandbox.js";

function treeDigest(root) {
  const lines = ["d ."];
  const walk = (abs, rel) => {
    for (const name of fs.readdirSync(abs).sort()) {
      const p = rel === "." ? name : `${rel}/${name}`;
      const st = fs.lstatSync(path.join(abs, name));
      if (st.isDirectory()) {
        lines.push(`d ${p}`);
        walk(path.join(abs, name), p);
      } else if (st.isFile()) {
        const sha = createHash("sha256").update(fs.readFileSync(path.join(abs, name))).digest("hex");
        lines.push(`f ${(st.mode & 0o111) !== 0 ? 755 : 644} ${sha} ${p}`);
      } else {
        throw new Error(`not a folder or a regular file: ${p}`);
      }
    }
  };
  walk(root, ".");
  return `sha256:${createHash("sha256").update(`${lines.join("\n")}\n`).digest("hex")}`;
}

const [command, ...rest] = process.argv.slice(2);
if (command === "digest") {
  console.log(treeDigest(rest[0]));
  process.exit(0);
}
const args = Object.fromEntries(
  rest.reduce((pairs, value, i, all) => (i % 2 === 0 ? [...pairs, [value.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (command !== "check" || !args.socket || !args.set || !args.digest || !args.policy) {
  console.error("usage: skills_check.mjs digest <set> | check --socket S --set DIR --digest PIN --policy YAML");
  process.exit(2);
}

const failures = [];
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
};
const base = fs.readFileSync(args.policy, "utf8");
const grant = (section) => {
  const at = base.indexOf(`  ${section}:\n`);
  if (at < 0) throw new Error(`no ${section} in ${args.policy}`);
  const end = at + section.length + 4;
  return `${base.slice(0, end)}    - /skills\n${base.slice(end)}`;
};
const readOnly = grant("read_only");
const writable = grant("read_write");
const skillMd = fs.readFileSync(path.join(args.set, "review/SKILL.md"), "utf8");

const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `skills-${process.pid}`,
  lease: { lease_id: "skills-lease", campaign_id: "skills-campaign", lease_epoch: 1 },
});
try {
  const info = sandbox.bindInfo();
  check("the handle names the set the helper packed", info.skills_digest === args.digest, `${info.skills_digest} vs ${args.digest}`);
  check("the sandbox is high assurance and enforcing", info.assurance === "high" && info.enforcing, JSON.stringify(info));

  const run = (command, policy) => sandbox.exec({ command, policy, timeoutMs: 15_000 });
  const read = await run("cat /skills/review/SKILL.md", readOnly);
  check("a call granted /skills reads the pinned bytes", read.code === 0 && read.stdout === skillMd.trim(), JSON.stringify(read));
  const denied = await run("cat /skills/review/SKILL.md", base);
  check(
    "the same read without the grant is refused (the grant is what opens it)",
    denied.code !== 0 && !denied.stdout.includes("name: review"),
    JSON.stringify({ code: denied.code, stderr: denied.stderr }),
  );
  const ran = await run("/skills/review/scripts/check.sh one", readOnly);
  check("a skill's script runs by its absolute path", ran.code === 0 && ran.stdout === "checked one", JSON.stringify(ran));
  const modes = await run("stat -c '%a %n' /skills /skills/review/SKILL.md /skills/review/scripts/check.sh", readOnly);
  check(
    "folders and scripts are 755, the rest 644",
    modes.stdout === "755 /skills\n644 /skills/review/SKILL.md\n755 /skills/review/scripts/check.sh",
    JSON.stringify(modes.stdout),
  );
  const write = await run("echo changed > /skills/review/SKILL.md", writable);
  check(
    "a call whose policy grants /skills read-write still cannot write it (EROFS)",
    write.code !== 0 && /Read-only file system/.test(write.stderr),
    JSON.stringify({ code: write.code, stderr: write.stderr }),
  );
  const create = await run("touch /skills/planted", writable);
  check("nor add a file to it", create.code !== 0 && /Read-only file system/.test(create.stderr), JSON.stringify(create.stderr));
  const scratch = await run("echo ok > in-workspace.txt && cat in-workspace.txt", writable);
  check("the same policy writes the lease's own folder (the write was not refused for another reason)", scratch.code === 0 && scratch.stdout === "ok", JSON.stringify(scratch));
  const after = await run("cat /skills/review/SKILL.md", readOnly);
  check("the set is unchanged", after.stdout === skillMd.trim());

  const probe = await sandbox.startHarness({
    argv: [
      "/usr/bin/python3",
      "-c",
      [
        "import errno",
        "try:",
        "    open('/skills/review/SKILL.md', 'a').write('x')",
        "    print('WROTE')",
        "except OSError as e:",
        "    print(errno.errorcode.get(e.errno, e.errno))",
        "print([l.split()[3] for l in open('/proc/mounts') if l.split()[1] == '/skills'])",
      ].join("\n"),
    ],
    wait: true,
    timeoutMs: 8_000,
  });
  const lines = String(probe.stdout || "").trim().split("\n");
  check("the harness uid (no AXIS) cannot write it either (EROFS)", lines[0] === "EROFS", JSON.stringify(probe));
  const opts = (lines[1] || "").replace(/[[\]' ]/g, "").split(",");
  check("/skills is mounted ro, nosuid, nodev", ["ro", "nosuid", "nodev"].every((o) => opts.includes(o)), lines[1]);

  const exported = await sandbox.exportWorkspace();
  const found = [];
  const look = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.isDirectory()) look(path.join(dir, e.name));
      else if (e.name === "SKILL.md" || e.name === "check.sh") found.push(path.join(dir, e.name));
    }
  };
  look(exported.path);
  check("an export carries the workspace, not the set", exported.files > 0 && found.length === 0, JSON.stringify({ files: exported.files, found }));
} finally {
  await sandbox.close();
}
if (failures.length) {
  console.error(`FAILED: ${failures.join(", ")}`);
  process.exit(1);
}
