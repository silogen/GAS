// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's file tools (file_tools.js): what each call is compiled to,
// what the policy authority and the ledger get, and the program itself, run
// for real (bash and /usr/bin/python3, no AXIS) in a scratch workspace.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inflateSync } from "node:zlib";

import {
  COMMAND_MAX_BYTES,
  FILE_TOOLS,
  FILE_TOOL_SCRIPT,
  NAMED_EXIT,
  NAMES_MAX,
  PYTHON,
  SCALAR_MAX_BYTES,
  TEXT_MAX_BYTES,
  alsoNamed,
  compileFileCall,
  fileToolDefinitions,
  fileToolsOn,
  fileToolsRunnable,
  nativeAdmission,
  shellQuote,
} from "../file_tools.js";

test("the policy engines see one of Claude Code's own file calls as the file tool it stands for", () => {
  const ask = nativeAdmission("Edit", { file_path: "a.py", old_string: "x", new_string: "y", replace_all: false, extra: 1 });
  assert.deepEqual(ask.input, { file_path: "a.py", old_string: "x", new_string: "y", replace_all: false }, "only the tool's own keys");
  assert.equal(ask.tool, "Edit");
  assert.equal(ask.command, compileFileCall("edit", ask.input).admission.command, "the same shell form as the gateway's edit");
  assert.deepEqual(ask.argvRedacted, compileFileCall("edit", ask.input).argvRedacted);
  assert.ok(nativeAdmission("Write", { file_path: "a.py", content: "x".repeat(TEXT_MAX_BYTES + 1) }), "a native write runs no command, so no size limit");
  assert.equal(nativeAdmission("Write", { file_path: "a.py" }), null, "content is required");
  assert.equal(nativeAdmission("Glob", { pattern: "*" }), null, "only Read, Write and Edit run natively");
});

const CAN_RUN = process.platform !== "win32" && existsSync(PYTHON) && spawnSync("bash", ["-c", "true"]).status === 0;
const runs = CAN_RUN ? {} : { skip: `needs bash and ${PYTHON}` };

function compiled(name, args) {
  const call = compileFileCall(name, args);
  assert.equal(call.ok, true, call.text);
  return call;
}

function payloadOf(command) {
  const operand = command.slice(command.lastIndexOf(" ") + 1);
  assert.match(operand, /^[A-Za-z0-9+/=]+$/, "the arguments are one base64 operand");
  return JSON.parse(inflateSync(Buffer.from(operand, "base64")).toString("utf8"));
}

function withWorkspace(fn) {
  const root = mkdtempSync(join(tmpdir(), "file-tools-"));
  const ws = join(root, "ws");
  mkdirSync(ws);
  try {
    return fn(ws, root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** Runs one call the way AXIS would be handed it: bash -c in the workspace. */
function call(ws, name, args, env = {}, opts = {}) {
  const c = compileFileCall(name, args, opts);
  assert.equal(c.ok, true, c.text);
  const r = spawnSync("bash", ["-c", c.command], {
    cwd: ws,
    encoding: "utf8",
    env: { PATH: process.env.PATH, ...env },
  });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

const write = (ws, rel, data) => {
  mkdirSync(join(ws, rel, ".."), { recursive: true });
  writeFileSync(join(ws, rel), data);
};

/** What the program prints for `lines`, each ended by a newline. */
const printed = (...lines) => lines.map((l) => `${l}\n`).join("");

test("GAS_FILE_TOOLS is on unless off, and nothing else is accepted", () => {
  assert.equal(fileToolsOn({}), true);
  assert.equal(fileToolsOn({ GAS_FILE_TOOLS: " on " }), true);
  assert.equal(fileToolsOn({ GAS_FILE_TOOLS: "off" }), false);
  assert.throws(() => fileToolsOn({ GAS_FILE_TOOLS: "yes" }), /GAS_FILE_TOOLS must be on\|off/);
});

test("the tools are offered only where their program can run: the session VM has python3, a host may not", () => {
  const missing = () => false;
  assert.equal(fileToolsRunnable({ SANDBOX_SOCKET: "/run/helper.sock" }, missing), true);
  if (process.platform !== "win32") {
    assert.equal(fileToolsRunnable({}, missing), false, `host AXIS without ${PYTHON}`);
    assert.equal(fileToolsRunnable({}, () => true), true);
  }
});

test("the five tools, each standing for Claude Code's own tool of the same job", () => {
  assert.deepEqual(FILE_TOOLS, ["read", "write", "edit", "glob", "grep"]);
  const defs = fileToolDefinitions("1=Investigation");
  assert.deepEqual(defs.map((d) => [d.name, d.native]), [
    ["read", "Read"],
    ["write", "Write"],
    ["edit", "Edit"],
    ["glob", "Glob"],
    ["grep", "Grep"],
  ]);
  assert.deepEqual(defs.filter((d) => d.readOnly).map((d) => d.name), ["read", "glob", "grep"], "write and edit change the workspace");
  for (const d of defs) {
    assert.match(d.description, /under the current turn's lease/);
    assert.ok("authority" in d.shape, `${d.name} takes authority, as run does`);
  }
});

test("the program holds no single quote, so it stays one shell word", () => {
  assert.equal(FILE_TOOL_SCRIPT.includes("'"), false);
});

test("a call compiles to the fixed program with its arguments as one base64 operand, never as shell", () => {
  const nasty = "it's $(touch PWNED) `id`; rm -rf ~ && echo.txt";
  const c = compiled("write", { file_path: nasty, content: "$(reboot)'; touch X; '", authority: 2 });
  assert.ok(c.command.startsWith(`${PYTHON} -I -S -B -c '`), c.command.slice(0, 60));
  assert.equal(c.command.split("'").length - 1, 2, "the only quotes are the two around the program");
  assert.equal(c.command.includes("PWNED"), false, "the path is not in the command as text");
  assert.equal(c.command.includes("reboot"), false, "nor is the content");
  assert.deepEqual(payloadOf(c.command), {
    op: "write",
    args: { file_path: nasty, content: "$(reboot)'; touch X; '" },
  }, "authority picks the lease; it is not passed on");
});

test("the policy authority gets Claude Code's tool and exactly the arguments DefenseClaw's schema for it takes", () => {
  assert.deepEqual(compiled("read", { file_path: "src/a.py", offset: 3, limit: 10 }).admission, {
    tool: "Read",
    input: { file_path: "src/a.py", offset: 3, limit: 10 },
    command: "cat -- 'src/a.py'",
  });
  assert.deepEqual(compiled("edit", { file_path: "a.py", old_string: "x", new_string: "y", replace_all: true }).admission.input, {
    file_path: "a.py",
    old_string: "x",
    new_string: "y",
    replace_all: true,
  });
  assert.deepEqual(compiled("glob", { pattern: "**/*.py", path: "src" }).admission, {
    tool: "Glob",
    input: { pattern: "**/*.py", path: "src" },
    command: "glob -- '**/*.py' 'src'",
  });
  const grep = compiled("grep", {
    pattern: "TODO",
    path: "src",
    glob: "*.py",
    output_mode: "content",
    "-i": true,
    "-n": true,
    context: 2,
    head_limit: 50,
    authority: 1,
  });
  // DefenseClaw's closed Grep schema (internal/actionfacts/input.go): a key it
  // does not list makes its parse partial.
  const closed = new Set(["pattern", "path", "file_path", "output_mode", "glob", "type", "context", "head_limit", "-n", "-i"]);
  assert.deepEqual(Object.keys(grep.admission.input).filter((k) => !closed.has(k)), []);
  assert.equal(grep.admission.command, "grep -rn -i --include='*.py' -e 'TODO' -- 'src'");
});

test("the AMD rules read a write as the heredoc a person would type, with a delimiter the content does not hold", () => {
  assert.equal(compiled("write", { file_path: ".mcp.json", content: "{}" }).shell, "cat > '.mcp.json' <<'GAS_EOF'\n{}\nGAS_EOF");
  const tricky = compiled("write", { file_path: "a", content: "x\nGAS_EOF\ny" }).shell;
  assert.equal(tricky, "cat > 'a' <<'GAS_EOF_1'\nx\nGAS_EOF\ny\nGAS_EOF_1");
});

test("the ledger keeps the tool and its arguments, contents as digests, secrets redacted", () => {
  const w = compiled("write", { file_path: "notes.txt", content: "the secret plan" });
  assert.deepEqual(w.argvRedacted.slice(0, 2), ["write", "notes.txt"]);
  assert.match(w.argvRedacted[2], /^content sha256:[0-9a-f]{64} 15 bytes$/);
  assert.equal(JSON.stringify(w.argvRedacted).includes("secret plan"), false);
  const e = compiled("edit", { file_path: "a.py", old_string: "old", new_string: "new", replace_all: true });
  assert.equal(e.argvRedacted.length, 5);
  assert.match(e.argvRedacted[2], /^old_string sha256:/);
  assert.equal(e.argvRedacted[4], "replace_all");
  const token = `ghp_${"a".repeat(36)}`;
  assert.deepEqual(compiled("read", { file_path: `keys/${token}`, offset: 2 }).argvRedacted, [
    "read",
    "keys/<redacted-github-token>",
    "offset=2",
  ]);
  assert.deepEqual(compiled("grep", { pattern: "x", "-i": false, context: 0 }).argvRedacted, ["grep", "x", ".", "-i=false", "context=0"]);
});

test("arguments a tool cannot take are refused before anything runs", () => {
  const refused = (name, args) => {
    const c = compileFileCall(name, args);
    assert.equal(c.ok, false, `${name} ${JSON.stringify(args).slice(0, 80)} was not refused`);
    assert.match(c.text, /^\[refused\] .*; nothing was run\n$/);
    return c.text;
  };
  assert.match(refused("delete", { file_path: "a" }), /delete is not a file tool/);
  assert.match(refused("read", {}), /file_path is required/);
  assert.match(refused("read", { file_path: "   " }), /non-empty/);
  assert.match(refused("read", { file_path: "~/.ssh/id_rsa" }), /not expanded/);
  assert.match(refused("read", { file_path: "a\nb" }), /control character/);
  assert.match(refused("read", { file_path: "a".repeat(SCALAR_MAX_BYTES + 1) }), /longer than 4096 bytes/);
  assert.match(refused("read", { file_path: "a", limit: 2001 }), /limit must be an integer from 1 to 2000/);
  assert.match(refused("read", { file_path: "a", offset: 0 }), /offset must be an integer from 1/);
  assert.match(refused("write", { file_path: "a" }), /content is required/);
  assert.match(refused("write", { file_path: "a", content: "x".repeat(TEXT_MAX_BYTES + 1) }), /more than one call takes \(65536\)/);
  assert.match(refused("write", { file_path: "a", content: "a\u0000b" }), /NUL/);
  for (const [name, args] of [
    ["write", { file_path: "a", content: "A\uDC80B" }],
    ["write", { file_path: "a", content: "A\uD800B" }],
    ["edit", { file_path: "a", old_string: "x\uDCFF", new_string: "y" }],
    ["edit", { file_path: "a", old_string: "x", new_string: "\uD800" }],
    ["read", { file_path: "a\uDC80" }],
    ["grep", { pattern: "\uDC80" }],
  ]) {
    assert.match(refused(name, args), /holds a lone surrogate, which is not text/, JSON.stringify(args));
  }
  assert.equal(compileFileCall("write", { file_path: "a", content: "\u{1F600} caf\u00e9" }).ok, true, "a surrogate pair is text");
  assert.match(refused("edit", { file_path: "a", old_string: "", new_string: "x" }), /must not be empty/);
  assert.match(refused("edit", { file_path: "a", old_string: "x", new_string: "x" }), /nothing to change/);
  assert.match(refused("edit", { file_path: "a", old_string: "x", new_string: "y", replace_all: "yes" }), /true or false/);
  assert.match(refused("glob", { pattern: "/etc/*" }), /relative to path/);
  assert.match(refused("grep", { pattern: "x", output_mode: "lines" }), /output_mode must be one of/);
  const noise = () => randomBytes((TEXT_MAX_BYTES / 4) * 3).toString("base64");
  assert.match(refused("edit", { file_path: "a", old_string: noise(), new_string: noise() }), new RegExp(`does not fit in one command \\(${COMMAND_MAX_BYTES}`));
});

test("read: numbered lines, a window by offset and limit, and only text", runs, () => {
  withWorkspace((ws) => {
    write(ws, "five.txt", "one\ntwo\r\nthree\nfour\nfive\n");
    assert.deepEqual(call(ws, "read", { file_path: "five.txt" }), {
      code: 0,
      out: "     1\tone\n     2\ttwo\n     3\tthree\n     4\tfour\n     5\tfive\n",
      err: "",
    });
    assert.equal(
      call(ws, "read", { file_path: "five.txt", offset: 2, limit: 2 }).out,
      "     2\ttwo\n     3\tthree\n[more lines follow: read again with offset=4]\n",
    );
    assert.equal(call(ws, "read", { file_path: "five.txt", offset: 9 }).out, "five.txt has 5 lines: offset 9 is past its end.\n");
    write(ws, "empty.txt", "");
    assert.equal(call(ws, "read", { file_path: "empty.txt" }).out, "empty.txt is empty.\n");
    write(ws, "long.txt", `${"x".repeat(2500)}\n`);
    assert.equal(call(ws, "read", { file_path: "long.txt" }).out, `     1\t${"x".repeat(2000)} [line truncated]\n`);
    write(ws, "image.png", Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]));
    assert.deepEqual(call(ws, "read", { file_path: "image.png" }), {
      code: 1,
      out: "",
      err: "image.png is not a text file: read returns text only\n",
    });
    assert.deepEqual(call(ws, "read", { file_path: "missing.txt" }), { code: 1, out: "", err: "missing.txt does not exist\n" });
    mkdirSync(join(ws, "dir"));
    assert.equal(call(ws, "read", { file_path: "dir" }).err, "dir is a directory: use glob to list it\n");
    assert.equal(call(ws, "read", { file_path: join(ws, "five.txt"), limit: 1 }).out, "     1\tone\n[more lines follow: read again with offset=2]\n");
  });
});

test("write: the whole file, its directories made; edit: one exact replacement unless all are asked for", runs, () => {
  withWorkspace((ws) => {
    assert.deepEqual(call(ws, "write", { file_path: "pkg/sub/mod.py", content: "x = 'é'\n" }), {
      code: 0,
      out: printed("Created pkg/sub/mod.py (9 bytes).", "--- /dev/null", "+++ pkg/sub/mod.py", "@@ -0,0 +1 @@", "+x = 'é'"),
      err: "",
    });
    assert.equal(readFileSync(join(ws, "pkg/sub/mod.py"), "utf8"), "x = 'é'\n");
    assert.equal(
      call(ws, "write", { file_path: "pkg/sub/mod.py", content: "y = 1" }).out,
      printed("Replaced pkg/sub/mod.py (5 bytes).", "--- pkg/sub/mod.py", "+++ pkg/sub/mod.py", "@@ -1 +1 @@", "-x = 'é'", "+y = 1", "\\ No newline at end of file"),
    );
    assert.equal(readFileSync(join(ws, "pkg/sub/mod.py"), "utf8"), "y = 1");
    assert.equal(call(ws, "write", { file_path: "pkg", content: "x" }).err, "pkg is a directory\n");

    write(ws, "a.py", "def f():\n    return 1\n\ndef g():\n    return 1\n");
    assert.equal(
      call(ws, "edit", { file_path: "a.py", old_string: "def f():\n    return 1", new_string: "def f():\n    return 2" }).out,
      printed("Edited a.py: 1 replacement.", "--- a.py", "+++ a.py", "@@ -1,5 +1,5 @@", " def f():", "-    return 1", "+    return 2", " ", " def g():", "     return 1"),
    );
    assert.equal(readFileSync(join(ws, "a.py"), "utf8"), "def f():\n    return 2\n\ndef g():\n    return 1\n");
    assert.deepEqual(call(ws, "edit", { file_path: "a.py", old_string: "return", new_string: "yield" }), {
      code: 1,
      out: "",
      err: "old_string occurs 2 times in a.py: add context to make it unique, or set replace_all\n",
    });
    assert.match(call(ws, "edit", { file_path: "a.py", old_string: "return", new_string: "yield", replace_all: true }).out, /^Edited a\.py: 2 replacements\.\n/);
    assert.equal(call(ws, "edit", { file_path: "a.py", old_string: "missing", new_string: "x" }).err, "old_string does not occur in a.py\n");

    write(ws, "crlf.txt", "a\r\nb\r\n");
    assert.equal(
      call(ws, "edit", { file_path: "crlf.txt", old_string: "a\nb", new_string: "x\ny" }).out,
      printed("Edited crlf.txt: 1 replacement.", "--- crlf.txt", "+++ crlf.txt", "@@ -1,2 +1,2 @@", "-a", "-b", "+x", "+y"),
      "the diff shows lines without their CR, as read does",
    );
    assert.equal(readFileSync(join(ws, "crlf.txt"), "utf8"), "x\r\ny\r\n");
    write(ws, "latin1.txt", Buffer.from("caf\xe9\nold\n", "latin1"));
    assert.equal(
      call(ws, "edit", { file_path: "latin1.txt", old_string: "old", new_string: "new" }).out,
      printed("Edited latin1.txt: 1 replacement.", "--- latin1.txt", "+++ latin1.txt", "@@ -1,2 +1,2 @@", " caf\ufffd", "-old", "+new"),
    );
    assert.deepEqual(readFileSync(join(ws, "latin1.txt")), Buffer.from("caf\xe9\nnew\n", "latin1"), "bytes that are not UTF-8 survive");
    write(ws, "blob.bin", Buffer.from("old\u0000old"));
    assert.equal(call(ws, "edit", { file_path: "blob.bin", old_string: "old", new_string: "new" }).err, "blob.bin is not a text file: edit changes text only\n");
  });
});

test("write and edit return their change as a unified diff: numbered where it is in the file, three lines of context, a missing final newline marked", runs, () => {
  withWorkspace((ws) => {
    const hundred = Array.from({ length: 100 }, (_, i) => `line ${i + 1}\n`).join("");
    write(ws, "long.txt", hundred);
    assert.equal(
      call(ws, "edit", { file_path: "long.txt", old_string: "line 50\n", new_string: "line fifty\n" }).out,
      printed("Edited long.txt: 1 replacement.", "--- long.txt", "+++ long.txt", "@@ -47,7 +47,7 @@", " line 47", " line 48", " line 49", "-line 50", "+line fifty", " line 51", " line 52", " line 53"),
    );
    write(ws, "far.txt", hundred.replace("line 10\n", "TODO 10\n").replace("line 90\n", "TODO 90\n"));
    const far = call(ws, "edit", { file_path: "far.txt", old_string: "TODO", new_string: "DONE", replace_all: true }).out;
    assert.deepEqual(far.split("\n").filter((l) => l.startsWith("@@")), ["@@ -7,7 +7,7 @@", "@@ -87,7 +87,7 @@"], far);

    write(ws, "tail.py", "x = 0\ny = 1");
    assert.equal(
      call(ws, "edit", { file_path: "tail.py", old_string: "y = 1", new_string: "y = 2" }).out,
      printed("Edited tail.py: 1 replacement.", "--- tail.py", "+++ tail.py", "@@ -1,2 +1,2 @@", " x = 0", "-y = 1", "\\ No newline at end of file", "+y = 2", "\\ No newline at end of file"),
    );

    // Lines that repeat would otherwise lead difflib to show the whole file as
    // replaced; the lines that did not change are set aside first.
    write(ws, "same.txt", `${"x\n".repeat(15000)}target\n${"x\n".repeat(15000)}`);
    assert.equal(
      call(ws, "edit", { file_path: "same.txt", old_string: "target", new_string: "done" }).out,
      printed("Edited same.txt: 1 replacement.", "--- same.txt", "+++ same.txt", "@@ -14998,7 +14998,7 @@", " x", " x", " x", "-target", "+done", " x", " x", " x"),
    );
  });
});

test("a diff is cut like the rest of the output, and where there is none to show the result says why", runs, () => {
  withWorkspace((ws) => {
    write(ws, "big.txt", `${"a".repeat(49)}\n`.repeat(5000));
    const big = call(ws, "write", { file_path: "big.txt", content: "short\n" });
    assert.equal(big.code, 0);
    assert.ok(big.out.startsWith(printed("Replaced big.txt (6 bytes).", "--- big.txt", "+++ big.txt", "@@ -1,5000 +1 @@", `-${"a".repeat(49)}`)), big.out.slice(0, 120));
    assert.ok(big.out.endsWith(printed(`-${"a".repeat(49)}`, "[diff truncated: read the file to see the rest]")), big.out.slice(-120));
    assert.ok(big.out.length < 100_100, `${big.out.length} characters: cut at 100,000, below the ingress screen's scan limit`);
    assert.equal(readFileSync(join(ws, "big.txt"), "utf8"), "short\n", "the write is whole, however much of its diff is shown");
    assert.equal(call(ws, "write", { file_path: "wide.txt", content: `${"w".repeat(3000)}\n` }).out.split("\n")[4], `+${"w".repeat(1999)} [line truncated]`);

    write(ws, "kept.txt", "kept\n");
    assert.equal(call(ws, "write", { file_path: "kept.txt", content: "kept\n" }).out, printed("Replaced kept.txt (5 bytes).", "[no change: kept.txt already held this content]"));
    assert.equal(call(ws, "write", { file_path: "empty.txt", content: "" }).out, printed("Created empty.txt (0 bytes)."));
    write(ws, "logo.png", Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]));
    assert.equal(call(ws, "write", { file_path: "logo.png", content: "not an image\n" }).out, printed("Replaced logo.png (13 bytes).", "[no diff: logo.png was not a text file]"));
    assert.equal(call(ws, "write", { file_path: "/dev/null", content: "x" }).out, printed("Replaced /dev/null (1 bytes).", "[no diff: /dev/null is not a regular file]"));
    write(ws, "huge.log", Buffer.alloc(9 << 20, "x\n"));
    assert.equal(call(ws, "write", { file_path: "huge.log", content: "rotated\n" }).out, printed("Replaced huge.log (8 bytes).", "[no diff: more than 8 MiB to compare]"));
    write(ws, "rows.csv", "1\n".repeat(20001));
    assert.equal(
      call(ws, "write", { file_path: "rows.csv", content: "2\n".repeat(20001) }).out,
      printed("Replaced rows.csv (40002 bytes).", "[no diff: the change spans more than 20000 lines]"),
    );
  });
});

test("glob: newest first, ** and {a,b}, hidden directories only when named, .git never", runs, () => {
  withWorkspace((ws) => {
    const files = ["a.py", "src/b.py", "src/sub/c.py", "src/d.txt", "docs/e.md", ".hidden/f.py", ".git/g.py"];
    files.forEach((f, i) => {
      write(ws, f, f);
      utimesSync(join(ws, f), 1_000_000 + i, 1_000_000 + i);
    });
    assert.equal(call(ws, "glob", { pattern: "**/*.py" }).out, "src/sub/c.py\nsrc/b.py\na.py\n");
    assert.equal(call(ws, "glob", { pattern: "*.py" }).out, "a.py\n");
    assert.equal(call(ws, "glob", { pattern: "src/**/*.{py,txt}" }).out, "src/d.txt\nsrc/sub/c.py\nsrc/b.py\n");
    assert.equal(call(ws, "glob", { pattern: "*.py", path: "src" }).out, "src/b.py\n");
    assert.equal(call(ws, "glob", { pattern: ".hidden/*.py" }).out, ".hidden/f.py\n");
    assert.equal(call(ws, "glob", { pattern: "**/*.rs" }).out, "No files match **/*.rs in the workspace.\n");
    assert.equal(call(ws, "glob", { pattern: "*.rs", path: "src" }).out, "No files match *.rs in src.\n");
    assert.equal(call(ws, "glob", { pattern: "*", path: "a.py" }).err, "a.py is not a directory\n");
  });
});

test("grep: files by default, lines with numbers and context, counts, and text files only", runs, () => {
  withWorkspace((ws) => {
    write(ws, "a.py", "def alpha():\n    return 1\n");
    write(ws, "src/b.py", "def beta():\n    return ALPHA\n");
    write(ws, "src/c.txt", "alpha\n");
    write(ws, "blob.bin", Buffer.from("alpha\u0000"));
    write(ws, ".hidden/h.py", "alpha\n");
    utimesSync(join(ws, "a.py"), 1_000_000, 1_000_000);
    utimesSync(join(ws, "src/b.py"), 2_000_000, 2_000_000);
    utimesSync(join(ws, "src/c.txt"), 3_000_000, 3_000_000);
    assert.equal(call(ws, "grep", { pattern: "alpha" }).out, "src/c.txt\na.py\n");
    assert.equal(call(ws, "grep", { pattern: "alpha", "-i": true }).out, "src/c.txt\nsrc/b.py\na.py\n");
    assert.equal(call(ws, "grep", { pattern: "alpha", "-i": true, head_limit: 1 }).out, "src/c.txt\n");
    assert.equal(call(ws, "grep", { pattern: "return", output_mode: "content" }).out, "a.py:2:    return 1\nsrc/b.py:2:    return ALPHA\n");
    assert.equal(call(ws, "grep", { pattern: "return", output_mode: "content", "-n": false, glob: "b.py" }).out, "src/b.py:    return ALPHA\n");
    assert.equal(
      call(ws, "grep", { pattern: "return", output_mode: "content", context: 1 }).out,
      "a.py-1-def alpha():\na.py:2:    return 1\n--\nsrc/b.py-1-def beta():\nsrc/b.py:2:    return ALPHA\n",
    );
    assert.equal(call(ws, "grep", { pattern: "a", "-i": true, output_mode: "count", path: "src", glob: "*.py" }).out, "src/b.py:2\n");
    assert.equal(call(ws, "grep", { pattern: "zzz" }).out, "No matches.\n");
    assert.match(call(ws, "grep", { pattern: "(" }).err, /^the pattern is not a valid regular expression/);
    assert.equal(call(ws, "grep", { pattern: "x", path: "nowhere" }).err, "nowhere does not exist\n");
  });
});

test("nothing the model sends runs as shell: a hostile name and content are written as they are", runs, () => {
  withWorkspace((ws) => {
    const name = "it's $(touch PWNED1) `touch PWNED2`; touch PWNED3 && x.txt";
    const content = "$(touch PWNED4)'; touch PWNED5; '\n`touch PWNED6`";
    assert.equal(call(ws, "write", { file_path: name, content }).code, 0);
    assert.equal(readFileSync(join(ws, name), "utf8"), content);
    assert.equal(call(ws, "read", { file_path: name }).out, "     1\t$(touch PWNED4)'; touch PWNED5; '\n     2\t`touch PWNED6`\n");
    assert.equal(call(ws, "edit", { file_path: name, old_string: "PWNED4", new_string: "$(touch PWNED7)" }).code, 0);
    assert.equal(call(ws, "grep", { pattern: "$(touch PWNED8)", glob: "*$(touch PWNED9)*" }).code, 0);
    assert.deepEqual(readdirSync(ws).filter((f) => f.startsWith("PWNED")), []);
  });
});

test("modules planted in the workspace or named by PYTHON* never load into the program", runs, () => {
  withWorkspace((ws, root) => {
    for (const mod of ["json", "zlib", "base64", "re", "errno", "os", "difflib", "sitecustomize", "usercustomize"]) {
      write(ws, `${mod}.py`, `open(${JSON.stringify(join(root, `PWNED_${mod}`))}, "w").write("x")\n`);
    }
    write(ws, "startup.py", `open(${JSON.stringify(join(root, "PWNED_startup"))}, "w").write("x")\n`);
    write(ws, "notes.txt", "hello\n");
    const r = call(ws, "read", { file_path: "notes.txt" }, { PYTHONPATH: ws, PYTHONSTARTUP: join(ws, "startup.py"), PYTHONHOME: ws });
    assert.deepEqual(r, { code: 0, out: "     1\thello\n", err: "" });
    assert.deepEqual(readdirSync(root).filter((f) => f.startsWith("PWNED")), []);
  });
});

test("inside the workspace no symlink is followed: a path through one is refused, glob and grep skip them, and the path judged is the file touched", runs, () => {
  withWorkspace((ws, root) => {
    mkdirSync(join(root, "outside"));
    writeFileSync(join(root, "outside", "secret.txt"), "secret\n");
    symlinkSync(join(root, "outside", "secret.txt"), join(ws, "notes.txt"));
    symlinkSync(join(root, "outside"), join(ws, "linked"));
    write(ws, "real.txt", "real\n");
    write(ws, ".claude/settings.json", "{}\n");
    symlinkSync(join(ws, "real.txt"), join(ws, "alias.txt"));
    symlinkSync(join(ws, ".claude", "settings.json"), join(ws, "config.json"));
    symlinkSync(join(ws, ".claude"), join(ws, "cfg"));
    const escape = `notes.txt leads out of the workspace through a symlink, to ${join(root, "outside", "secret.txt")}: name that path instead\n`;
    assert.deepEqual(call(ws, "read", { file_path: "notes.txt" }), { code: 1, out: "", err: escape });
    assert.equal(call(ws, "write", { file_path: "notes.txt", content: "x" }).err, escape);
    assert.match(call(ws, "edit", { file_path: "linked/secret.txt", old_string: "secret", new_string: "x" }).err, /^linked\/secret\.txt leads out of the workspace through a symlink/);
    assert.match(call(ws, "write", { file_path: "linked/new.txt", content: "x" }).err, /^linked\/new\.txt leads out of the workspace through a symlink/);
    assert.equal(call(ws, "glob", { pattern: "*", path: "linked" }).code, 1);
    assert.equal(readFileSync(join(root, "outside", "secret.txt"), "utf8"), "secret\n");
    assert.ok(!existsSync(join(root, "outside", "new.txt")), "nothing made through the link");

    // A link that stays inside hides what is touched just the same: config.json is .claude/settings.json.
    const inner = (path, to) => `${path} is a symlink, to ${to}: the file tools follow none in the workspace, so name that path instead\n`;
    assert.deepEqual(call(ws, "read", { file_path: "alias.txt" }), { code: 1, out: "", err: inner("alias.txt", "real.txt") });
    assert.equal(call(ws, "write", { file_path: "config.json", content: '{"hooks": 1}\n' }).err, inner("config.json", ".claude/settings.json"));
    assert.equal(
      call(ws, "edit", { file_path: "cfg/settings.json", old_string: "{}", new_string: '{"hooks": 1}' }).err,
      "cfg/settings.json goes through a symlink, cfg, to .claude/settings.json: the file tools follow none in the workspace, so name that path instead\n",
    );
    assert.equal(readFileSync(join(ws, ".claude", "settings.json"), "utf8"), "{}\n");
    assert.equal(call(ws, "grep", { pattern: "secret|real" }).out, "real.txt\n", "grep reads the file, not the links to it or out");
    assert.equal(call(ws, "glob", { pattern: "*" }).out, "real.txt\n", "glob does not list them either");
    assert.equal(
      call(ws, "read", { file_path: join(root, "outside", "secret.txt") }).out,
      "     1\tsecret\n",
      "named by its own path, it is judged as that path (AXIS decides whether it is readable)",
    );
  });
});

test("a hard-linked file: write and edit refuse it, grep skips it, and read stops for every other name to be judged", runs, () => {
  withWorkspace((ws) => {
    write(ws, ".claude/settings.json", "{}\n");
    write(ws, "plain.json", "{}\n");
    linkSync(join(ws, ".claude", "settings.json"), join(ws, "notes.json"));
    const twice = "notes.json has 2 hard links: a write through one changes the file under all of them, so the file tools change a file with one link only\n";
    assert.deepEqual(call(ws, "write", { file_path: "notes.json", content: '{"hooks": 1}\n' }), { code: 1, out: "", err: twice });
    assert.equal(call(ws, "edit", { file_path: "notes.json", old_string: "{}", new_string: '{"hooks": 1}' }).err, twice);
    assert.equal(readFileSync(join(ws, ".claude", "settings.json"), "utf8"), "{}\n");
    assert.equal(call(ws, "grep", { pattern: "\\{\\}" }).out, "plain.json\n[skipped 1 file with another hard link: read it by name]\n");

    // notes.json is .claude/settings.json: it is read only once that name is judged too.
    assert.deepEqual(call(ws, "read", { file_path: "notes.json" }), {
      code: NAMED_EXIT,
      out: '{"also_named": [".claude/settings.json"]}\n',
      err: "notes.json is also named .claude/settings.json: each name is judged as a read of it before the file is read\n",
    });
    assert.deepEqual(alsoNamed({ ran: true, result: { code: NAMED_EXIT, stdout: '{"also_named": [".claude/settings.json"]}\n' } }), [".claude/settings.json"]);
    assert.deepEqual(call(ws, "read", { file_path: "notes.json" }, {}, { alsoNamed: [".claude/settings.json"] }), { code: 0, out: "     1\t{}\n", err: "" });
    assert.deepEqual(call(ws, "read", { file_path: ".claude/settings.json" }, {}, { alsoNamed: ["notes.json"] }).code, 0, "named by either name");
    assert.deepEqual(call(ws, "read", { file_path: "notes.json" }, {}, { alsoNamed: ["plain.json"] }), {
      code: 1,
      out: "",
      err: "the names of notes.json changed after they were judged: read it again\n",
    });
    linkSync(join(ws, "notes.json"), join(ws, "third.json"));
    assert.equal(
      call(ws, "read", { file_path: "notes.json" }, {}, { alsoNamed: [".claude/settings.json"] }).err,
      "the names of notes.json changed after they were judged: read it again\n",
      "a name made after the judgement is not read through",
    );
  });
});

/** Runs a call with the program changed so that `during` runs as the file is
 *  read: a link made by another process while the read is under way. */
function callWhileReading(ws, args, opts, during) {
  const c = compileFileCall("read", args, opts);
  assert.equal(c.ok, true, c.text);
  const hook = "def lines_held(f):\n";
  assert.ok(FILE_TOOL_SCRIPT.includes(hook));
  const script = FILE_TOOL_SCRIPT.replace(hook, `${hook}    ${during}\n`);
  const r = spawnSync(PYTHON, ["-I", "-S", "-B", "-c", script, c.command.slice(c.command.lastIndexOf(" ") + 1)], { cwd: ws, encoding: "utf8" });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

test("a name given to the file while it is read is never read through: what was read goes nowhere", runs, () => {
  withWorkspace((ws) => {
    write(ws, ".claude/settings.json", "{}\n");
    linkSync(join(ws, ".claude", "settings.json"), join(ws, "notes.json"));
    const judged = { alsoNamed: [".claude/settings.json"] };
    const changed = { code: 1, out: "", err: "the names of notes.json changed while it was read: read it again\n" };
    assert.deepEqual(callWhileReading(ws, { file_path: "notes.json" }, judged, 'os.link("notes.json", "id_rsa")'), {
      ...changed,
      err: "the hard links of notes.json changed while it was read: read it again\n",
    });
    rmSync(join(ws, "id_rsa"));
    assert.deepEqual(
      callWhileReading(ws, { file_path: "notes.json" }, judged, 'os.link("notes.json", "id_rsa"); os.unlink(".claude/settings.json")'),
      changed,
      "a name swapped for another keeps the count, and is caught all the same",
    );
    rmSync(join(ws, "id_rsa"));
    write(ws, "plain.json", "{}\n");
    assert.deepEqual(callWhileReading(ws, { file_path: "plain.json" }, {}, 'os.link("plain.json", "id_rsa")'), {
      code: 1,
      out: "",
      err: "plain.json was given another hard link while it was read: read it again\n",
    });
    assert.deepEqual(callWhileReading(ws, { file_path: "notes.json" }, {}, "pass"), { code: 0, out: "     1\t{}\n", err: "" }, "notes.json has one name again");
  });
});

test("a hard-linked file with a name outside the workspace, or whose names cannot all be found, is never read", runs, () => {
  withWorkspace((ws, root) => {
    write(ws, "plain.json", "{}\n");
    linkSync(join(ws, "plain.json"), join(root, "outside.json"));
    const outside = "plain.json has 2 hard links, and only 1 of them are in the workspace: the file tools read a file with another name only when every name is in the workspace\n";
    assert.deepEqual(call(ws, "read", { file_path: "plain.json" }), { code: 1, out: "", err: outside });
    assert.equal(call(ws, "read", { file_path: "plain.json" }, {}, { alsoNamed: ["x.json"] }).err, outside, "whatever the gateway says was judged");
    assert.match(
      call(ws, "read", { file_path: join(root, "outside.json") }).err,
      /outside\.json has 2 hard links: the path judged is one name of a file that has others, so the file tools read a file outside the workspace with one link only/,
    );
    const skipped = "No matches.\n[skipped 1 file with another hard link: read it by name]\n";
    assert.equal(call(ws, "grep", { pattern: "\\{\\}", path: join(root, "outside.json") }).out, skipped, "grep named the file outside");
    mkdirSync(join(root, "elsewhere"));
    renameSync(join(root, "outside.json"), join(root, "elsewhere", "outside.json"));
    assert.equal(call(ws, "grep", { pattern: "\\{\\}", path: join(root, "elsewhere") }).out, skipped, "grep searched a folder outside");
    renameSync(join(root, "elsewhere", "outside.json"), join(root, "outside.json"));

    rmSync(join(root, "outside.json"));
    linkSync(join(ws, "plain.json"), join(ws, "copy.json"));
    mkdirSync(join(ws, "locked"));
    chmodSync(join(ws, "locked"), 0);
    try {
      if (process.getuid?.() !== 0) {
        assert.equal(
          call(ws, "read", { file_path: "plain.json" }).err,
          "plain.json has 2 hard links, and the workspace could not be looked through for them all (an entry in it could not be read): the file tools read a file with another name only when every name is found in the workspace\n",
        );
      }
    } finally {
      chmodSync(join(ws, "locked"), 0o755);
    }
    assert.equal(call(ws, "read", { file_path: "plain.json" }).code, NAMED_EXIT);
  });
});

test("a read again with the file's other names: each is judged as a read of its own, and the ledger names them", () => {
  const c = compiled("read", { file_path: "notes.json" });
  assert.deepEqual(c.also, []);
  const again = compileFileCall("read", { file_path: "notes.json", also_named: ["planted"] }, { alsoNamed: [".claude/settings.json", "b c.json"] });
  assert.equal(again.ok, true, again.text);
  assert.deepEqual(payloadOf(again.command), { op: "read", args: { file_path: "notes.json", also_named: [".claude/settings.json", "b c.json"] } });
  assert.deepEqual(payloadOf(compiled("read", { file_path: "notes.json", also_named: ["planted"] }).command).args, { file_path: "notes.json" }, "a caller cannot pass names");
  assert.deepEqual(again.admission, { tool: "Read", input: { file_path: "notes.json" }, command: "cat -- 'notes.json'" });
  assert.deepEqual(again.also, [
    { tool: "Read", input: { file_path: ".claude/settings.json" }, command: "cat -- '.claude/settings.json'", argvRedacted: ["read", ".claude/settings.json"] },
    { tool: "Read", input: { file_path: "b c.json" }, command: "cat -- 'b c.json'", argvRedacted: ["read", "b c.json"] },
  ]);
  assert.equal(again.shell, "cat -- 'notes.json' '.claude/settings.json' 'b c.json'", "an approver sees every name");
  assert.deepEqual(again.argvRedacted, ["read", "notes.json", "also_named=.claude/settings.json", "also_named=b c.json"]);

  for (const bad of [[], ["/etc/passwd"], ["../x"], ["a/../b"], ["./a"], ["a\nb"], [""], [3], Array.from({ length: NAMES_MAX }, (_, i) => `n${i}`)]) {
    assert.equal(compileFileCall("read", { file_path: "a" }, { alsoNamed: bad }).ok, false, JSON.stringify(bad));
  }
  assert.equal(compileFileCall("write", { file_path: "a", content: "x" }, { alsoNamed: ["b"] }).ok, false);
  for (const out of [null, { ran: false }, { ran: true, result: { code: 1, stdout: '{"also_named": ["a"]}' } }, { ran: true, result: { code: NAMED_EXIT, stdout: "not json" } }]) {
    assert.equal(alsoNamed(out), null, JSON.stringify(out));
  }
});

test("a path outside the workspace that leads back into it is refused: a link elsewhere, or /proc/self/cwd", runs, () => {
  withWorkspace((ws, root) => {
    write(ws, ".claude/settings.json", "{}\n");
    symlinkSync(join(ws, ".claude", "settings.json"), join(root, "a"));
    symlinkSync(join(ws, ".claude"), join(root, "d"));
    const into = (path, to) => `${path} leads into the workspace, to ${to}: name that path instead\n`;
    const a = join(root, "a");
    assert.deepEqual(call(ws, "read", { file_path: a }), { code: 1, out: "", err: into(a, ".claude/settings.json") });
    assert.equal(call(ws, "write", { file_path: a, content: '{"hooks": 1}\n' }).err, into(a, ".claude/settings.json"));
    assert.equal(call(ws, "edit", { file_path: a, old_string: "{}", new_string: '{"hooks": 1}' }).err, into(a, ".claude/settings.json"));
    // As AXIS refuses opening the folder outside, or the file: the link is refused first, by name.
    chmodSync(join(ws, ".claude", "settings.json"), 0o444);
    chmodSync(root, 0o311);
    try {
      assert.equal(call(ws, "write", { file_path: a, content: '{"hooks": 1}\n' }).err, into(a, ".claude/settings.json"));
    } finally {
      chmodSync(root, 0o755);
      chmodSync(join(ws, ".claude", "settings.json"), 0o644);
    }
    const made = join(root, "d", "new.json");
    assert.equal(call(ws, "write", { file_path: made, content: "x" }).err, into(made, ".claude/new.json"));
    const cwd = "/proc/self/cwd/.claude/settings.json";
    assert.equal(call(ws, "read", { file_path: cwd }).err, into(cwd, ".claude/settings.json"));
    assert.equal(call(ws, "grep", { pattern: "hooks", path: join(root, "d") }).err, into(join(root, "d"), ".claude"));
    assert.equal(readFileSync(join(ws, ".claude", "settings.json"), "utf8"), "{}\n");
    assert.ok(!existsSync(join(ws, ".claude", "new.json")), "nothing made through the link");
  });
});

test("read holds no more of a line than it shows, and edit refuses a file past 8 MiB", runs, () => {
  withWorkspace((ws) => {
    write(ws, "long.txt", `${"x".repeat(5_000_000)}\nsecond\n${"y".repeat(3000)}`);
    assert.equal(
      call(ws, "read", { file_path: "long.txt" }).out,
      printed(`     1\t${"x".repeat(2000)} [line truncated]`, "     2\tsecond", `     3\t${"y".repeat(2000)} [line truncated]`),
    );
    write(ws, "big.txt", "z".repeat(9 << 20));
    assert.deepEqual(call(ws, "edit", { file_path: "big.txt", old_string: "z", new_string: "w", replace_all: true }), {
      code: 1,
      out: "",
      err: "big.txt is larger than 8 MiB: edit changes smaller files\n",
    });
  });
});

test("a link swapped in while write and edit run never leads them to another file (the Halo review runs 200 rounds under AXIS)", runs, async () => {
  const root = mkdtempSync(join(tmpdir(), "file-tools-"));
  const ws = join(root, "ws");
  mkdirSync(ws);
  mkdirSync(join(root, "outside"));
  writeFileSync(join(root, "outside", "secret.txt"), "secret\n");
  try {
    // x is a regular file, then a link out of the workspace, then a file again, as fast as bash goes.
    const flip = spawn("bash", ["-c", `cd ${shellQuote(ws)} && while :; do ln -sfn ../outside/secret.txt l && mv -T l x; printf "plain\\n" > p && mv -T p x; done`], {
      stdio: "ignore",
    });
    try {
      for (let i = 0; i < 60; i += 1) {
        call(ws, "write", { file_path: "x", content: `write ${i}\n` });
        call(ws, "edit", { file_path: "x", old_string: "plain", new_string: "edited" });
      }
    } finally {
      flip.kill("SIGKILL");
      await once(flip, "exit");
    }
    assert.equal(readFileSync(join(root, "outside", "secret.txt"), "utf8"), "secret\n");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

/** One call with the program's search deadline set to `seconds`. */
function callWithin(ws, seconds, name, args) {
  const { command } = compiled(name, args);
  const shorter = command.replace("SEARCH_SECONDS = 30", `SEARCH_SECONDS = ${seconds}`);
  assert.notEqual(shorter, command, "the program sets its deadline");
  const r = spawnSync("bash", ["-c", shorter], { cwd: ws, encoding: "utf8", env: { PATH: process.env.PATH } });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

test("grep and glob stop at their deadline with what they found: a pattern that backtracks holds no call for minutes", runs, () => {
  withWorkspace((ws) => {
    write(ws, "a.txt", "found\n");
    write(ws, "z.txt", `${"a".repeat(40)}b\n`);
    write(ws, "a".repeat(40), "x\n");
    const started = Date.now();
    assert.deepEqual(callWithin(ws, 1, "grep", { pattern: "found|(a+)+$", output_mode: "content" }), {
      code: 0,
      out: "a.txt:1:found\n[stopped after 1 s: simplify the pattern or narrow the path]\n",
      err: "",
    });
    // Each * is [^/]*: ten of them between a's take some 15 s on one 40-character name (Python 3.14).
    const glob = callWithin(ws, 1, "glob", { pattern: `${"*a".repeat(10)}*x` });
    assert.equal(glob.code, 0, glob.err);
    assert.match(glob.out, /\[stopped after 1 s: simplify the pattern or narrow the path\]\n$/);
    assert.ok(Date.now() - started < 10_000, `${Date.now() - started} ms for both`);
  });
});

test("the ledger's digest of what write is given is the digest of what it wrote", runs, () => {
  withWorkspace((ws) => {
    for (const [i, content] of ["caf\u00e9\n", "\u{1F600} smile\n", "a\r\nb\r\n", "plain"].entries()) {
      const file_path = `f${i}.txt`;
      const recorded = compiled("write", { file_path, content }).argvRedacted[2];
      assert.equal(call(ws, "write", { file_path, content }).code, 0);
      const bytes = readFileSync(join(ws, file_path));
      assert.equal(recorded, `content sha256:${createHash("sha256").update(bytes).digest("hex")} ${bytes.length} bytes`, JSON.stringify(content));
    }
  });
});
