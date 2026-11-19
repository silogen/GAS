// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { guestClaudeTtyArgv } from "./guest_argv.js";

const here = dirname(fileURLToPath(import.meta.url));
const gating = join(here, "../../scripts/tool_gating.env.sh");
const hasPython = spawnSync("python3", ["-c", "pass"]).status === 0 && spawnSync("bash", ["-c", "true"]).status === 0;

/** What tool_gating.env.sh's own builder prints for the same inputs, its
 *  launch planning replaced by the inputs. */
function fromGating(o) {
  const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
  const arr = (a) => `(${(a || []).map(q).join(" ")})`;
  const script = [
    `. ${q(gating)}`,
    "axis_guest_launch() {",
    `  AXIS_ALLOWED_TOOLS=${q(o.allowed)}; AXIS_DISALLOWED_TOOLS=${q(o.disallowed)}`,
    `  AXIS_GUEST_ISOLATION=${arr(o.isolation)}; AXIS_PERMISSION_PROMPT=${arr(o.permissionPrompt)}`,
    `  AXIS_GUEST_APPEND=${q(o.append || "")}; AXIS_GUEST_SESSION=${q(o.session || "")}; AXIS_GUEST_TIMEOUT=${q(o.timeout || "")}`,
    `  AXIS_CLAUDE_ENV=${arr(o.claudeEnv)}; AXIS_HARNESS_ENV=${arr(o.harnessEnv)}`,
    "}",
    `MODEL=${q(o.model || "")}`,
    `axis_guest_claude_tty_argv ${q(o.permissionMode || "default")}`,
    'printf %s "$HARNESS_ARGV"',
  ].join("\n");
  const r = spawnSync("bash", ["--noprofile", "--norc", "-c", script], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
}

const cases = {
  "a minimal launch": {
    allowed: "mcp__axis__run",
    disallowed: "Bash,Edit,Write",
    isolation: ["--bare"],
    claudeEnv: ["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1", "ENABLE_TOOL_SEARCH=false"],
    model: "m",
  },
  "GAS's prompt, planning and a model": {
    allowed: "mcp__axis__run,mcp__axis__submit_plan",
    disallowed: "Bash,Task,Agent",
    isolation: ["--setting-sources", "", "--strict-mcp-config", "--tools", "TodoWrite", "--system-prompt", 'You are "GAS".\n\tUse run — only run.\u001b[0m'],
    permissionPrompt: ["--permission-prompt-tool", "mcp__axis__permission"],
    claudeEnv: ["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1", "ENABLE_TOOL_SEARCH=false"],
    harnessEnv: ["CLAUDE_CODE_ENABLE_TODO_TOOLS=1"],
    timeout: "660000",
    model: "Qwen3-8B-GGUF",
    session: "0b6f0c1e-7a8d-4f1e-9c2a-3d4e5f607182",
    append: "memory: été \u2028 ünïcode, a=b,c",
    permissionMode: "acceptEdits",
  },
  "the minimal prompt, no tools": {
    allowed: "mcp__axis__run",
    disallowed: "Bash",
    isolation: ["--setting-sources", "", "--strict-mcp-config", "--tools", "", "--system-prompt", "CWD: /home/harness\nDate: 2026-11-19"],
    claudeEnv: ["CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1", "ENABLE_TOOL_SEARCH=false"],
  },
};

for (const [name, o] of Object.entries(cases)) {
  test(`guest argv matches tool_gating.env.sh: ${name}`, { skip: !hasPython && "needs bash and python3" }, () => {
    const env = [...(o.claudeEnv || []), ...(o.harnessEnv || [])];
    assert.equal(guestClaudeTtyArgv({ ...o, env }), fromGating(o));
  });
}

test("guest argv refuses what tool_gating.env.sh refuses", () => {
  const o = { allowed: "a", disallowed: "b", isolation: ["--bare"] };
  assert.throws(() => guestClaudeTtyArgv({ ...o, permissionMode: "bypassPermissions" }), /never runs in bypassPermissions/);
  assert.throws(() => guestClaudeTtyArgv({ ...o, append: "x".repeat(128 * 1024) }), /past the 131072 bytes/);
  assert.throws(() => guestClaudeTtyArgv({ ...o, env: ["NOEQUALS"] }), /has no =/);
});

test("the command line reads its inputs from a file, a byte order mark too, and writes the argv as UTF-8", () => {
  const dir = mkdtempSync(join(tmpdir(), "guest-argv-"));
  const o = { allowed: "a", disallowed: "b", isolation: ["--system-prompt", "été — ünïcode"] };
  writeFileSync(join(dir, "in.json"), `\uFEFF${JSON.stringify(o)}`);
  const r = spawnSync(process.execPath, [join(here, "guest_argv.js"), join(dir, "in.json"), join(dir, "out")], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(readFileSync(join(dir, "out"), "utf8"), guestClaudeTtyArgv(o));
  const bad = spawnSync(process.execPath, [join(here, "guest_argv.js"), join(dir, "in.json")], { encoding: "utf8" });
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /usage/);
});
