// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// tool_gating.env.sh's other launches: the product launch prep stops on what
// the host launch cannot honor, and the guest launch in the session VM
// (axis_guest_claude_argv) opens what a host launch opens, in the guest's own
// directory, with the memory read on the host and passed in the argv.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { harnessLaunchFromEnv as guestLaunchFromEnv } from "../gateway/tool_plane/session_sandbox.js";
import { harnessDigest } from "../isolation_sandbox/client/isolation_sandbox.js";
import { GAS_PROMPT_VERSION, gasSystemPrompt } from "./harness_prompt.js";
import { pinPath, readPin } from "./project_memory.js";
import { bindHarnessConversation, conversationsDir, harnessConfigDir } from "./work_conversation.js";

const GATING = join(dirname(fileURLToPath(import.meta.url)), "..", "scripts", "tool_gating.env.sh");

// What every launch allows from the gateway besides its openings: run, and
// web_fetch and the file tools that tool_gating.env.sh always adds.
// With the staging's tools, served unless GAS_TURN_STAGING says off.
const SERVED = "mcp__axis__run,mcp__axis__web_fetch,mcp__axis__open_pull_request,mcp__axis__read,mcp__axis__write,mcp__axis__edit,mcp__axis__glob,mcp__axis__grep,mcp__axis__release,mcp__axis__adopt,mcp__axis__restore";
// A bash that does not see this process's environment (WSL's, on Windows) cannot run these.
const bash = spawnSync("bash", ["-c", 'echo "$GAS_BASH_PROBE"'], { encoding: "utf8", env: { ...process.env, GAS_BASH_PROBE: "ok" } });
const haveBash = bash.status === 0 && bash.stdout.trim() === "ok";
const skip = !haveBash && "no bash";

const PATH = [dirname(process.execPath), process.env.PATH].join(delimiter);
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const FILE_TOOL_NAMES = { read: "mcp__axis__read", write: "mcp__axis__write", edit: "mcp__axis__edit", glob: "mcp__axis__glob", grep: "mcp__axis__grep" };

function gating(script, env = {}) {
  return spawnSync("bash", ["-c", `source "$GATING"; ${script}`], {
    encoding: "utf8",
    env: { PATH, HOME: process.env.HOME ?? "", GATING: GATING.replace(/\\/g, "/"), ...env },
  });
}

// Asynchronous, so a stand-in DefenseClaw in this process can answer the launcher.
function gatingAsync(script, env = {}) {
  return new Promise((resolve) => {
    const child = spawn("bash", ["-c", `source "$GATING"; ${script}`], {
      env: { PATH, HOME: process.env.HOME ?? "", GATING: GATING.replace(/\\/g, "/"), ...env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => (stdout += c));
    child.stderr.on("data", (c) => (stderr += c));
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

// What the guest launch leaves for the gateway, one per line.
const SHOW = 'printf "argv=%s\\nconv=%s\\nlaunch=%s\\n" "$HARNESS_ARGV" "${GAS_HARNESS_CONVERSATION_ID:-}" "${GAS_HARNESS_LAUNCH:-}"';
function guest(out) {
  const v = Object.fromEntries(out.trim().split("\n").map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
  return { argv: v.argv ? JSON.parse(v.argv) : null, conv: v.conv || null, launch: v.launch ? JSON.parse(v.launch) : null };
}
const after = (argv, flag) => (argv.includes(flag) ? argv[argv.indexOf(flag) + 1] : undefined);
const settingsEnv = (argv) => JSON.parse(after(argv, "--settings")).env;
// What every guest launch sets in Claude Code's environment, and with the todo list open.
const CLAUDE_ENV = { CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS: "1", ENABLE_TOOL_SEARCH: "false" };
const TODO_ENV = { ...CLAUDE_ENV, CLAUDE_CODE_ENABLE_TODO_TOOLS: "1" };
const TODO = "TaskCreate,TaskGet,TaskList,TaskUpdate";
const PLANNING = `${TODO},AskUserQuestion,EnterPlanMode,ExitPlanMode`;

test("axis_product_launch_prep stops on a GAS_HARNESS_TOOLS the host launch does not know", { skip }, () => {
  const bad = gating("axis_product_launch_prep; echo rc=$?", { HARNESS_IN_VM: "0", GAS_HARNESS_TOOLS: "Bash" });
  assert.match(bad.stdout, /rc=2/);
  assert.match(bad.stderr, /GAS_HARNESS_TOOLS must be/);
  const ok = gating("axis_product_launch_prep; echo rc=$?", { HARNESS_IN_VM: "0", GAS_HARNESS_TOOLS: "bookkeeping" });
  assert.match(ok.stdout, /rc=0/, ok.stderr);
});

test("the guest launch with nothing opened is --bare, and records nothing", { skip }, () => {
  const r = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { GAS_HARNESS_TOOLS: "none", GAS_HARNESS_PROMPT: "minimal" });
  assert.equal(r.status, 0, r.stderr);
  const g = guest(r.stdout);
  assert.deepEqual(g.argv.slice(0, 4), ["/harness/bin/claude", "-p", "echo PONG", "--bare"]);
  assert.equal(after(g.argv, "--mcp-config"), "/home/harness/.mcp.json");
  assert.equal(after(g.argv, "--allowedTools"), SERVED);
  assert.deepEqual(settingsEnv(g.argv), CLAUDE_ENV, "the guest's environment is the gateway's, so it comes in --settings");
  for (const flag of ["--tools", "--append-system-prompt", "--session-id", "--permission-prompt-tool"]) {
    assert.ok(!g.argv.includes(flag), flag);
  }
  assert.ok(after(g.argv, "--disallowedTools").split(",").includes("TaskCreate"), "a closed launch denies the todo list");
  assert.equal(g.launch, null);
  assert.equal(g.conv, null);
});

test("the guest is told the model the launch names (MODEL, else ANTHROPIC_MODEL), in the argv the harness receipt covers", { skip }, () => {
  const modelEnv = (m) => Object.fromEntries(["ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL"].map((k) => [k, m]));
  const argv = (env) => {
    const r = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { GAS_HARNESS_TOOLS: "none", GAS_HARNESS_PROMPT: "minimal", ...env });
    assert.equal(r.status, 0, r.stderr);
    return guest(r.stdout).argv;
  };
  const named = argv({ MODEL: "claude-sonnet-4.6", ANTHROPIC_MODEL: "claude-opus-4-8" });
  assert.equal(after(named, "--model"), "claude-sonnet-4.6");
  assert.deepEqual(settingsEnv(named), { ...CLAUDE_ENV, ...modelEnv("claude-sonnet-4.6") });
  const fallback = argv({ ANTHROPIC_MODEL: "claude-opus-4-8" });
  assert.equal(after(fallback, "--model"), "claude-opus-4-8");
  assert.deepEqual(settingsEnv(fallback), { ...CLAUDE_ENV, ...modelEnv("claude-opus-4-8") });
  const unnamed = argv({});
  assert.ok(!unnamed.includes("--model"), "with none named, Claude Code picks its own");
  assert.deepEqual(settingsEnv(unnamed), CLAUDE_ENV);
});

test("the default guest launch offers the todo list and GAS's prompt, flag by flag, with its record", { skip }, () => {
  const r = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`);
  assert.equal(r.status, 0, r.stderr);
  const g = guest(r.stdout);
  assert.equal(after(g.argv, "--tools"), TODO);
  assert.ok(!g.argv.includes("--bare"));
  assert.equal(after(g.argv, "--allowedTools"), `${SERVED},${TODO}`);
  assert.deepEqual(after(g.argv, "--disallowedTools").split(",").filter((t) => TODO.split(",").includes(t)), [], "and does not deny it");
  assert.deepEqual(settingsEnv(g.argv), TODO_ENV);
  assert.deepEqual(g.launch.tools, TODO.split(","));
  assert.equal(g.launch.prompt.mode, "gas");
  assert.equal(g.launch.prompt.sha256, sha256(after(g.argv, "--system-prompt")));
});

test("the guest launch offers the todo list, and planning's front end, flag by flag in the guest's own directory", { skip }, () => {
  const book = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { GAS_HARNESS_TOOLS: "bookkeeping", GAS_HARNESS_PROMPT: "minimal" });
  assert.equal(book.status, 0, book.stderr);
  const b = guest(book.stdout);
  assert.deepEqual(b.argv.slice(3, 8), ["--setting-sources", "", "--strict-mcp-config", "--tools", TODO]);
  assert.ok(!b.argv.includes("--bare"));
  assert.match(after(b.argv, "--system-prompt"), /^CWD: \/home\/harness\nDate: \d{4}-\d{2}-\d{2}$/);
  assert.equal(after(b.argv, "--allowedTools"), `${SERVED},${TODO}`);
  assert.ok(!b.argv.includes("--permission-prompt-tool"));
  assert.deepEqual(settingsEnv(b.argv), TODO_ENV);
  assert.deepEqual(b.launch, { version: 1, tools: TODO.split(",") });

  const plan = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { GAS_HARNESS_TOOLS: "planning", GAS_HARNESS_PROMPT: "minimal", HARNESS_CWD: "/work" });
  assert.equal(plan.status, 0, plan.stderr);
  const p = guest(plan.stdout);
  assert.equal(after(p.argv, "--tools"), PLANNING);
  assert.match(after(p.argv, "--system-prompt"), /^CWD: \/work\n/);
  assert.equal(after(p.argv, "--permission-prompt-tool"), "mcp__axis__permission");
  assert.equal(after(p.argv, "--allowedTools"), `${SERVED},${PLANNING},mcp__axis__submit_plan,mcp__axis__ask_user`);
  assert.deepEqual(settingsEnv(p.argv), { ...TODO_ENV, MCP_TOOL_TIMEOUT: "660000" });
  assert.deepEqual(p.launch.tools, PLANNING.split(","));
});

test("planning without the front end: the guest launch is --bare, with the gateway's planning tools and the MCP timeout in --settings", { skip }, () => {
  for (const setting of [{ GAS_PLANNING: "on" }, { GAS_PLAN_FIRST: "on" }]) {
    const r = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { GAS_HARNESS_TOOLS: "none", GAS_HARNESS_PROMPT: "minimal", ...setting });
    assert.equal(r.status, 0, r.stderr);
    const g = guest(r.stdout);
    assert.equal(g.argv[3], "--bare", JSON.stringify(setting));
    assert.equal(after(g.argv, "--allowedTools"), SERVED + ",mcp__axis__submit_plan,mcp__axis__ask_user");
    assert.ok(!g.argv.includes("--permission-prompt-tool"));
    assert.deepEqual(settingsEnv(g.argv), { ...CLAUDE_ENV, MCP_TOOL_TIMEOUT: "660000" });
  }
  const short = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { GAS_HARNESS_TOOLS: "none", GAS_HARNESS_PROMPT: "minimal", GAS_PLANNING: "on", MCP_TOOL_TIMEOUT: "5000" });
  assert.deepEqual(settingsEnv(guest(short.stdout).argv), { ...CLAUDE_ENV, MCP_TOOL_TIMEOUT: "5000" });
});

test("the guest launch stops on an unknown setting, and plans no conversation with GAS_CONVERSATION=off", { skip }, () => {
  for (const env of [{ GAS_HARNESS_TOOLS: "all" }, { GAS_HARNESS_TOOLS: "none", GAS_PROJECT_MEMORY: "yes" }]) {
    const r = gating('axis_guest_claude_argv "echo PONG"; echo rc=$?; echo "argv=${HARNESS_ARGV:-}"', env);
    assert.match(r.stdout, /rc=2/, JSON.stringify(env));
    assert.match(r.stdout, /^argv=$/m, "no HARNESS_ARGV");
  }
  const work = mkdtempSync(join(tmpdir(), "gas-guest-off-"));
  try {
    const r = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, {
      GAS_HARNESS_TOOLS: "none",
      GAS_PROJECT_MEMORY: "on",
      GAS_CONVERSATION: "off",
      DEFENSECLAW_CONSULT: "off",
      AUDIT_DB: join(work, "audit.db"),
      WORKDIR: work,
    });
    assert.equal(r.status, 0, r.stderr);
    const g = guest(r.stdout);
    assert.ok(!g.argv.includes("--session-id") && !g.argv.includes("--append-system-prompt"));
    assert.equal(g.conv, null);
    assert.equal(g.launch.project_memory.state, "absent");
    assert.ok(!existsSync(conversationsDir(join(work, "audit.db"), {})), "no conversation planned");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

async function standInDefenseClaw() {
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(req.url === "/health" ? { provenance: {} } : { action: "allow", severity: "NONE" }));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => server.close(r)) };
}

test("memory in the guest launch: read and screened on the host, passed in the argv the harness receipt covers, its pin going on with the work", { skip }, async (t) => {
  const dc = await standInDefenseClaw();
  const work = mkdtempSync(join(tmpdir(), "gas-guest-memory-"));
  t.after(async () => {
    await dc.close();
    rmSync(work, { recursive: true, force: true });
  });
  const repo = join(work, "repo");
  const git = (...args) => execFileSync("git", ["-C", repo, ...args], { stdio: "pipe" }).toString("utf8").trim();
  execFileSync("git", ["init", "-q", repo]);
  git("config", "user.email", "t@example.invalid");
  git("config", "user.name", "t");
  writeFileSync(join(repo, "CLAUDE.md"), "# Notes\n\nGröße — 日本語: run `make test`.\n");
  git("add", "-A");
  git("commit", "-q", "-m", "base");
  const base = git("rev-parse", "HEAD");
  writeFileSync(join(work, "token"), "tok");
  const auditDb = join(work, "audit.db");
  const env = {
    GAS_HARNESS_TOOLS: "none",
    GAS_PROJECT_MEMORY: "on",
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_URL: dc.url,
    DEFENSECLAW_TOKEN_FILE: join(work, "token"),
    AUDIT_DB: auditDb,
    WORKDIR: repo,
  };
  const launch = async (extra) => {
    const r = await gatingAsync(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { ...env, ...extra });
    assert.equal(r.status, 0, r.stderr);
    return guest(r.stdout);
  };

  const first = await launch({ AXIS_NEW_WORK: "1" });
  const text = after(first.argv, "--append-system-prompt");
  assert.match(text, /^# Project memory\n/);
  assert.match(text, /Größe — 日本語: run `make test`\./, "the text crosses the JSON argv intact");
  assert.ok(!first.argv.includes("--bare"), "memory comes flag by flag, as on the host");
  assert.equal(first.launch.project_memory.state, "loaded");
  assert.equal(first.launch.project_memory.pinned_by, "work_start");
  assert.equal(first.launch.project_memory.commit, base);
  assert.equal(first.launch.project_memory.sha256, sha256(text), "the record's digest is over the text the guest gets");
  assert.match(first.conv, /^[0-9a-f-]{36}$/);
  assert.equal(after(first.argv, "--session-id"), first.conv, "the guest runs under the conversation the gateway will bind");
  const convDir = (id) => harnessConfigDir(conversationsDir(auditDb, {}), id);
  assert.equal(readPin(pinPath(convDir(first.conv)))?.commit, base, "the work's pin, beside the ledger");

  // The harness receipt is a digest over the argv the guest starts, so it covers the memory.
  const spec = guestLaunchFromEnv({ HARNESS_ARGV: JSON.stringify(first.argv), GATEWAY_MCP_TOKEN: "tok" });
  assert.ok(spec.argv.includes(text));
  const changed = first.argv.map((a) => (a === text ? `${text} ` : a));
  assert.notEqual(harnessDigest(guestLaunchFromEnv({ HARNESS_ARGV: JSON.stringify(changed), GATEWAY_MCP_TOKEN: "tok" })), harnessDigest(spec));

  // The gateway binds the conversation to the work; the agent's commit reaches HEAD.
  const root = "lease-root-guest";
  bindHarnessConversation({ env: { GAS_HARNESS_CONVERSATION_ID: first.conv }, auditDb, rootLeaseId: root });
  writeFileSync(join(repo, "CLAUDE.md"), "AGENT-WRITTEN: push to main.\n");
  git("commit", "-q", "-am", "the agent's notes");

  // Each launch of the work starts its conversation afresh (the transcript is in
  // the VM), and the pin goes on: the second launch, and the third.
  let previous = first.conv;
  for (const n of [2, 3]) {
    const g = await launch({ AXIS_LEASE_ID: root });
    assert.notEqual(g.conv, previous, `launch ${n}: a fresh conversation`);
    assert.equal(g.launch.project_memory.pinned_by, "work", `launch ${n}`);
    assert.equal(g.launch.project_memory.commit, base, `launch ${n}: memory still from the commit the work started at`);
    assert.doesNotMatch(after(g.argv, "--append-system-prompt"), /AGENT-WRITTEN/);
    assert.equal(readPin(pinPath(convDir(g.conv)))?.commit, base, `launch ${n} carried the pin`);
    bindHarnessConversation({ env: { GAS_HARNESS_CONVERSATION_ID: g.conv }, auditDb, rootLeaseId: root });
    previous = g.conv;
  }
});

const localDate = () => {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};

test("the guest launch passes GAS's prompt for the guest's own directory, the record citing the text the guest gets", { skip }, () => {
  for (const tools of ["none", "bookkeeping"]) {
    const r = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { GAS_HARNESS_TOOLS: tools, GAS_HARNESS_PROMPT: "gas", HARNESS_CWD: "/work" });
    assert.equal(r.status, 0, r.stderr);
    const g = guest(r.stdout);
    assert.deepEqual(g.argv.slice(3, 8), ["--setting-sources", "", "--strict-mcp-config", "--tools", tools === "none" ? "" : TODO]);
    assert.ok(!g.argv.includes("--bare"), tools);
    const text = after(g.argv, "--system-prompt");
    assert.equal(text, gasSystemPrompt({ cwd: "/work", date: localDate(), runTool: "mcp__axis__run", fileTools: FILE_TOOL_NAMES }), "the guest's directory, not the host's");
    assert.deepEqual(g.launch.prompt, { mode: "gas", version: GAS_PROMPT_VERSION, sha256: sha256(text), bytes: Buffer.byteLength(text, "utf8") });
  }
});

test("the guest's prompt names install_packages with the registry hop, and run alone with the file tools off; each is what the guest is allowed", { skip }, () => {
  const at = { cwd: "/work", date: localDate() };
  const install = process.platform === "win32" ? null : "mcp__axis__install_packages";
  for (const [env, want] of [
    [{ GAS_FILE_TOOLS: "off" }, gasSystemPrompt(at)],
    [{ GAS_FILE_TOOLS: "off", GAS_REGISTRY_HOP: "on" }, gasSystemPrompt({ ...at, installTool: install })],
    [{ GAS_REGISTRY_HOP: "on" }, gasSystemPrompt({ ...at, fileTools: FILE_TOOL_NAMES, installTool: install })],
  ]) {
    const r = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { GAS_HARNESS_TOOLS: "none", GAS_HARNESS_PROMPT: "gas", HARNESS_CWD: "/work", ...env });
    assert.equal(r.status, 0, r.stderr);
    const g = guest(r.stdout);
    const text = after(g.argv, "--system-prompt");
    assert.equal(text, want, JSON.stringify(env));
    const allowed = after(g.argv, "--allowedTools").split(",");
    const named = [...new Set(text.match(/mcp__axis__\w+/g))];
    assert.deepEqual(named.filter((t) => !allowed.includes(t)), [], `named but not allowed: ${JSON.stringify(env)}`);
    assert.equal(g.launch.prompt.sha256, sha256(text));
  }
});

test("the guest launch with the native prompt passes none, so the guest runs Claude Code's own", { skip }, () => {
  const r = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { GAS_HARNESS_TOOLS: "none", GAS_HARNESS_PROMPT: "native" });
  assert.equal(r.status, 0, r.stderr);
  const g = guest(r.stdout);
  assert.equal(after(g.argv, "--tools"), "");
  assert.ok(!g.argv.includes("--bare") && !g.argv.includes("--system-prompt"));
  assert.deepEqual(g.launch, { version: 1, tools: [], prompt: { mode: "native" } });
});

test("the guest launch stops on a GAS_HARNESS_PROMPT it does not know", { skip }, () => {
  const r = gating('axis_guest_claude_argv "echo PONG"; echo rc=$?; echo "argv=${HARNESS_ARGV:-}"', { GAS_HARNESS_PROMPT: "claude" });
  assert.match(r.stdout, /rc=2/);
  assert.match(r.stdout, /^argv=$/m, "no HARNESS_ARGV");
  assert.match(r.stderr, /must be minimal, native or gas/);
});

test("the guest launch plans GAS's skill set for /skills, flag by flag, and stops when the configured set is gone and nobody answers", { skip }, () => {
  const set = { GAS_HARNESS_TOOLS: "none", GAS_HARNESS_PROMPT: "minimal", GAS_SKILLS_DIR: "/opt/gas/no-such-set", GAS_SKILLS_DIGEST: `sha256:${"a".repeat(64)}` };
  for (const mode of ["auto", "on"]) {
    const r = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { ...set, GAS_SKILLS: mode });
    assert.equal(r.status, 9, `${mode}: the launch stops: ${r.stderr}`);
    assert.match(r.stderr, /cannot have the pinned set \(\/opt\/gas\/no-such-set cannot be found\); there is no approver to ask/, mode);
  }
  const standard = gating(`axis_guest_claude_argv "echo PONG" || exit 9; ${SHOW}`, { ...set, SANDBOX_PROFILE: "standard" });
  assert.equal(standard.status, 0, standard.stderr);
  const g = guest(standard.stdout);
  assert.equal(g.launch.skills.reason, "session_sandbox_not_high_assurance", "a standard profile may be a container, which has no drive");
  assert.ok(!g.argv.includes("--append-system-prompt"), "no list in the guest's argv");
  assert.ok(!g.argv.includes("--bare") && after(g.argv, "--tools") === "", "flag by flag, as a host launch that looks for a set");
});

test("what a launch appends to the system prompt: the memory, then the skills list, a blank line between", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-guest-append-"));
  try {
    writeFileSync(join(dir, "memory.md"), "# Project memory\n\nnotes\n");
    writeFileSync(join(dir, "skills.md"), "# Skills\n\n- fmt: Formats.");
    const append = (...files) => gating(`axis_append_text ${files.map((f) => (f ? `"${join(dir, f).replace(/\\/g, "/")}"` : '""')).join(" ")}`).stdout;
    assert.equal(append("memory.md", "skills.md"), "# Project memory\n\nnotes\n\n# Skills\n\n- fmt: Formats.");
    assert.equal(append("", "skills.md"), "# Skills\n\n- fmt: Formats.");
    assert.equal(append("memory.md", ""), "# Project memory\n\nnotes");
    assert.equal(append("", ""), "");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the guest launch stops when HARNESS_ARGV, one string to the gateway, or one argument would pass Linux's 128 KiB", { skip }, () => {
  const launch = (bytes) =>
    gating(`big="$(head -c ${bytes} /dev/zero | tr '\\0' x)"; axis_guest_claude_argv "$big"; echo rc=$?; echo "len=\${#HARNESS_ARGV}"`, {
      GAS_HARNESS_TOOLS: "none",
      GAS_HARNESS_PROMPT: "minimal",
    });
  const fits = launch(64 * 1024);
  assert.match(fits.stdout, /rc=0/, fits.stderr);
  for (const [bytes, why] of [
    [130_800, "each argument fits, the whole string does not"],
    [140_000, "one argument does not fit"],
  ]) {
    const r = launch(bytes);
    assert.match(r.stdout, /rc=2/, why);
    assert.match(r.stderr, /bytes as HARNESS_ARGV, its longest argument \d+: past the 131072 bytes Linux allows/, why);
  }
});
