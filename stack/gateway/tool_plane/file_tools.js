// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's file tools (on unless GAS_FILE_TOOLS=off): read, write, edit,
// glob and grep on /mcp, each one governed call the way run is. A call takes run's
// path through unified_server.js: the turn's lease, the policy authority's
// verdict, the broker's receipt, then AXIS (the session VM, or host AXIS)
// under the lease's envelope policy, recorded as axis.toolcall. A ReadOnly
// turn's policy keeps the workspace read-only, so there it can only read.
//
// What the policy authority judges. DefenseClaw gets each call as Claude
// Code's own Read, Write, Edit, Glob or Grep (shared/admission/defenseclaw.js)
// with exactly the arguments its schemas for those tools accept, so its path
// and content rules apply to the call itself rather than to a shell string.
// The AMD rules read a command, so they get the shell command a person would
// type for the call (cat for read, a heredoc for write, grep for grep), which
// carries the path and the content where their rules look. An approver sees
// that command too.
//
// What runs. A fixed program (FILE_TOOL_SCRIPT, python3 in isolated mode: no
// environment variables, no site packages, nothing on sys.path from the
// workspace) with the call's arguments as one base64 operand. Nothing the
// model sends is ever shell syntax, so what runs is the call that was judged.
// The program refuses a path inside the workspace that a symlink leads out
// of, so the path judged is the path touched. AXIS still decides what the
// call can reach.
//
// What comes back is text only. A file with a NUL byte is refused as binary,
// so no image reaches the model past the ingress screen, which reads text.
// write and edit return their change as a unified diff, which the program
// makes with difflib and cuts like the rest of its output. The screen reads a
// read result without the line numbers, and a diff without the marks in front
// of its lines (inference_plane/ingress_screen.js).
//
// Arguments stay within what DefenseClaw parses whole (4 KiB for a path or
// pattern, 64 KiB for any other string); a larger call is refused here, before
// anything is asked or run. The ledger records each call as its tool and
// arguments, with contents as digests (argv_redacted), and tool.name names it.

import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { deflateSync } from "node:zlib";
import { z } from "zod";

import { FILE_TOOLS } from "../../shared/ingress.js";
import { redactCommand } from "./axis.js";
import { hostAxisRuns } from "./session_sandbox.js";

export { FILE_TOOLS };

/** GAS_FILE_TOOLS: on (the default) or off. Any other value stops the gateway. */
export function fileToolsOn(env = process.env) {
  const value = String(env.GAS_FILE_TOOLS ?? "").trim() || "on";
  if (value !== "on" && value !== "off") throw new Error(`GAS_FILE_TOOLS must be on|off, got ${value}`);
  return value === "on";
}

/** Whether the program can run where calls run: the session VM's rootfs has
 *  PYTHON; on host AXIS it has to be on the host. */
export function fileToolsRunnable(env = process.env, exists = existsSync) {
  return !hostAxisRuns(env) || exists(PYTHON);
}

// DefenseClaw's own limits (internal/actionfacts/limits.go): maxScalarBytes
// for a path or pattern, maxCommandBytes for any one string.
export const SCALAR_MAX_BYTES = 4096;
export const TEXT_MAX_BYTES = 65536;
// One bash -c operand, under Linux's 128 KiB limit on a single argument.
export const COMMAND_MAX_BYTES = 120_000;
export const READ_MAX_LINES = 2000;
export const CONTEXT_MAX_LINES = 20;
export const PYTHON = "/usr/bin/python3";

// Runs in the sandbox as `python3 -I -S -B -c '<this>' <base64 call>`. It must
// hold no single quote. Output is capped below the ingress screen's scan
// limit, so a long result is cut rather than tainting the session unscanned.
export const FILE_TOOL_SCRIPT = String.raw`
import base64
import difflib
import errno
import json
import os
import re
import sys
import zlib

OUT_CHARS = 100000
READ_LINES = 2000
LINE_CHARS = 2000
MATCH_CHARS = 500
LIST_MAX = 500
VISIT_MAX = 200000
GREP_FILE_BYTES = 8 << 20
HEAD_BYTES = 8192
DIFF_BYTES = 8 << 20
DIFF_LINES = 20000
DIFF_CONTEXT = 3
HUNK = re.compile(r"@@ -(\d+)(,\d+)? \+(\d+)(,\d+)? @@")
CWD = os.getcwd()


class Refused(Exception):
    pass


def emit(text, stream):
    stream.buffer.write(text.encode("utf-8", "replace"))


def inside(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def shown(path):
    if inside(path, CWD):
        return os.path.relpath(path, CWD)
    return path


def target(raw):
    given = os.path.normpath(os.path.join(CWD, raw))
    if inside(given, CWD):
        real = os.path.realpath(given)
        if not inside(real, CWD):
            raise Refused("%s leads out of the workspace through a symlink, to %s: name that path instead" % (raw, real))
    return given


def encode(text):
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace")


class Lines:
    def __init__(self):
        self.parts = []
        self.used = 0
        self.full = False

    def add(self, line):
        if self.full or self.used + len(line) + 1 > OUT_CHARS:
            self.full = True
            return False
        self.parts.append(line)
        self.used += len(line) + 1
        return True

    def text(self):
        return "".join(part + "\n" for part in self.parts)


def op_read(a):
    path = target(a["file_path"])
    name = shown(path)
    if os.path.isdir(path):
        raise Refused("%s is a directory: use glob to list it" % name)
    start = a.get("offset") or 1
    count = a.get("limit") or READ_LINES
    out = Lines()
    seen = 0
    resume = None
    with open(path, "rb") as f:
        if b"\0" in f.read(HEAD_BYTES):
            raise Refused("%s is not a text file: read returns text only" % name)
        f.seek(0)
        for number, raw in enumerate(f, 1):
            seen = number
            if number < start:
                continue
            if len(out.parts) >= count:
                resume = number
                break
            if b"\0" in raw:
                raise Refused("%s is not a text file: read returns text only" % name)
            line = raw.decode("utf-8", "replace").rstrip("\n")
            if line.endswith("\r"):
                line = line[:-1]
            if len(line) > LINE_CHARS:
                line = line[:LINE_CHARS] + " [line truncated]"
            if not out.add("%6d\t%s" % (number, line)):
                resume = number
                break
    if not out.parts:
        if seen == 0:
            return "%s is empty.\n" % name
        return "%s has %d lines: offset %d is past its end.\n" % (name, seen, start)
    text = out.text()
    if resume:
        text += "[more lines follow: read again with offset=%d]\n" % resume
    return text


def held(path, name):
    if not os.path.isfile(path):
        return "%s is not a regular file" % name
    try:
        with open(path, "rb") as f:
            return f.read(DIFF_BYTES + 1)
    except OSError:
        return "%s could not be read" % name


def lines_of(data):
    lines = data.split(b"\n")
    last = lines.pop()
    return [line + b"\n" for line in lines] + ([last] if last else [])


def trimmed(a, b):
    most = min(len(a), len(b))
    head = 0
    while head < most and a[head] == b[head]:
        head += 1
    tail = 0
    while tail < most - head and a[-1 - tail] == b[-1 - tail]:
        tail += 1
    start = max(head - DIFF_CONTEXT, 0)
    cut = max(tail - DIFF_CONTEXT, 0)
    return start, a[start:len(a) - cut], b[start:len(b) - cut]


def diff_lines(name, before, after, created):
    start, a, b = trimmed(lines_of(before), lines_of(after))
    if max(len(a), len(b)) > DIFF_LINES:
        yield "[no diff: the change spans more than %d lines]" % DIFF_LINES
        return
    old = "/dev/null" if created else name
    for raw in difflib.diff_bytes(difflib.unified_diff, a, b, encode(old), encode(name), n=DIFF_CONTEXT):
        line = raw.decode("utf-8", "replace")
        ended = line.endswith("\n")
        if ended:
            line = line[:-1]
        if line.endswith("\r"):
            line = line[:-1]
        hunk = HUNK.match(line)
        if hunk:
            line = "@@ -%d%s +%d%s @@" % (int(hunk.group(1)) + start, hunk.group(2) or "", int(hunk.group(3)) + start, hunk.group(4) or "")
        if len(line) > LINE_CHARS:
            line = line[:LINE_CHARS] + " [line truncated]"
        yield line
        if not ended:
            yield "\\ No newline at end of file"


def changed(summary, name, before, after, created=False):
    out = Lines()
    out.add(summary)
    if not isinstance(before, bytes):
        out.add("[no diff: %s]" % before)
    elif b"\0" in before:
        out.add("[no diff: %s was not a text file]" % name)
    elif max(len(before), len(after)) > DIFF_BYTES:
        out.add("[no diff: more than %d MiB to compare]" % (DIFF_BYTES >> 20))
    elif before == after and not created:
        out.add("[no change: %s already held this content]" % name)
    else:
        for line in diff_lines(name, before, after, created):
            if not out.add(line):
                return out.text() + "[diff truncated: read the file to see the rest]\n"
    return out.text()


def op_write(a):
    path = target(a["file_path"])
    name = shown(path)
    if os.path.isdir(path):
        raise Refused("%s is a directory" % name)
    existed = os.path.lexists(path)
    before = held(path, name) if existed else b""
    parent = os.path.dirname(path)
    if not os.path.isdir(parent):
        os.makedirs(parent)
    data = encode(a["content"])
    with open(path, "wb") as f:
        f.write(data)
    summary = "%s %s (%d bytes)." % ("Replaced" if existed else "Created", name, len(data))
    return changed(summary, name, before, data, created=not existed)


def op_edit(a):
    path = target(a["file_path"])
    name = shown(path)
    old = a["old_string"]
    new = a["new_string"]
    if not old or old == new:
        raise Refused("old_string must be non-empty and differ from new_string")
    if os.path.isdir(path):
        raise Refused("%s is a directory" % name)
    with open(path, "rb") as f:
        data = f.read()
    if b"\0" in data:
        raise Refused("%s is not a text file: edit changes text only" % name)
    text = data.decode("utf-8", "surrogateescape")
    found = text.count(old)
    if found == 0 and "\r\n" in text and "\n" in old and "\r\n" not in old:
        old = old.replace("\n", "\r\n")
        new = new.replace("\n", "\r\n")
        found = text.count(old)
    if found == 0:
        raise Refused("old_string does not occur in %s" % name)
    if found > 1 and not a.get("replace_all"):
        raise Refused("old_string occurs %d times in %s: add context to make it unique, or set replace_all" % (found, name))
    done = found if a.get("replace_all") else 1
    after = encode(text.replace(old, new, done))
    with open(path, "wb") as f:
        f.write(after)
    return changed("Edited %s: %d replacement%s." % (name, done, "" if done == 1 else "s"), name, data, after)


def expand(pattern):
    start = pattern.find("{")
    if start < 0:
        return [pattern]
    depth = 0
    for end in range(start, len(pattern)):
        if pattern[end] == "{":
            depth += 1
        elif pattern[end] == "}":
            depth -= 1
            if depth == 0:
                break
    else:
        return [pattern]
    alternatives = []
    current = ""
    depth = 0
    for ch in pattern[start + 1:end]:
        if ch == "," and depth == 0:
            alternatives.append(current)
            current = ""
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        current += ch
    alternatives.append(current)
    if len(alternatives) < 2:
        return [pattern]
    out = []
    for alternative in alternatives:
        out.extend(expand(pattern[:start] + alternative + pattern[end + 1:]))
        if len(out) > 256:
            raise Refused("the pattern has more than 256 brace alternatives")
    return out


def translate(pattern):
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:[^/]+/)*")
            i += 3
            continue
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[" and pattern.find("]", i + 2) > 0:
            end = pattern.find("]", i + 2)
            body = pattern[i + 1:end].replace("\\", "\\\\")
            if body.startswith("!"):
                body = "^" + body[1:]
            out.append("[" + body + "]")
            i = end
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def glob_regex(pattern):
    try:
        return re.compile("(?:" + "|".join(translate(p) for p in expand(pattern)) + ")\\Z")
    except re.error as e:
        raise Refused("%s is not a glob this tool can read: %s" % (pattern, e))


def walk(base, hidden, stopped):
    visited = 0
    for root, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d != ".git" and (hidden or not d.startswith(".")))
        for name in sorted(files):
            if not hidden and name.startswith("."):
                continue
            visited += 1
            if visited > VISIT_MAX:
                stopped.append(True)
                return
            yield os.path.join(root, name)


def newest_first(paths):
    def mtime(path):
        try:
            return os.lstat(path).st_mtime
        except OSError:
            return 0
    return sorted(paths, key=lambda path: (-mtime(path), path))


def op_glob(a):
    pattern = a["pattern"]
    base = target(a.get("path") or ".")
    if not os.path.isdir(base):
        raise Refused("%s is not a directory" % shown(base))
    rx = glob_regex(pattern)
    hidden = pattern.startswith(".") or "/." in pattern
    stopped = []
    hits = [path for path in walk(base, hidden, stopped) if rx.match(os.path.relpath(path, base))]
    out = Lines()
    for path in newest_first(hits)[:LIST_MAX]:
        if not out.add(shown(path)):
            break
    text = out.text() or "No files match %s in %s.\n" % (pattern, "the workspace" if base == CWD else shown(base))
    if len(hits) > len(out.parts):
        text += "[%d more files: narrow the pattern or the path]\n" % (len(hits) - len(out.parts))
    if stopped:
        text += "[stopped after %d files: narrow the path]\n" % VISIT_MAX
    return text


def op_grep(a):
    try:
        rx = re.compile(a["pattern"], re.IGNORECASE if a.get("-i") else 0)
    except re.error as e:
        raise Refused("the pattern is not a valid regular expression: %s" % e)
    base = target(a.get("path") or ".")
    mode = a.get("output_mode") or "files_with_matches"
    numbered = a.get("-n", True)
    around = a.get("context") or 0
    head = a.get("head_limit") or 0
    only = glob_regex(a["glob"]) if a.get("glob") else None
    by_path = only is not None and "/" in a["glob"]
    stopped = []
    if os.path.isfile(base):
        files = [base]
    elif os.path.isdir(base):
        files = walk(base, False, stopped)
    else:
        raise Refused("%s does not exist" % shown(base))
    out = Lines()
    listed = []
    for path in files:
        if only is not None:
            key = os.path.relpath(path, base) if by_path and path != base else os.path.basename(path)
            if not only.match(key):
                continue
        if path != base and os.path.islink(path) and inside(path, CWD) and not inside(os.path.realpath(path), CWD):
            continue
        try:
            if os.path.getsize(path) > GREP_FILE_BYTES:
                continue
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if b"\0" in data[:HEAD_BYTES]:
            continue
        lines = data.decode("utf-8", "replace").split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        hits = [i for i, line in enumerate(lines) if rx.search(line)]
        if not hits:
            continue
        name = shown(path)
        if mode == "files_with_matches":
            listed.append(path)
            continue
        if mode == "count":
            out.add("%s:%d" % (name, len(hits)))
        else:
            if around and out.parts:
                out.add("--")
            marked = set(hits)
            keep = sorted(set(k for i in hits for k in range(max(0, i - around), min(len(lines), i + around + 1))))
            previous = None
            for k in keep:
                if previous is not None and k != previous + 1:
                    out.add("--")
                line = lines[k].rstrip("\r")
                if len(line) > MATCH_CHARS:
                    line = line[:MATCH_CHARS] + " [line truncated]"
                mark = ":" if k in marked else "-"
                out.add("%s%s%d%s%s" % (name, mark, k + 1, mark, line) if numbered else "%s%s%s" % (name, mark, line))
                previous = k
                if head and len(out.parts) >= head:
                    break
        if out.full or (head and len(out.parts) >= head):
            break
    for path in newest_first(listed)[:head or None]:
        out.add(shown(path))
    text = out.text() or "No matches.\n"
    if out.full:
        text += "[output truncated: narrow the search, or set head_limit]\n"
    if stopped:
        text += "[stopped after %d files: narrow the path]\n" % VISIT_MAX
    return text


OPS = {"read": op_read, "write": op_write, "edit": op_edit, "glob": op_glob, "grep": op_grep}
DENIED = (errno.EACCES, errno.EPERM, errno.EROFS)


def main():
    try:
        call = json.loads(zlib.decompress(base64.b64decode(sys.argv[1])).decode("utf-8"))
        op = OPS[call["op"]]
        args = call["args"]
    except Exception:
        emit("unreadable file tool call\n", sys.stderr)
        return 2
    try:
        emit(op(args), sys.stdout)
        return 0
    except Refused as e:
        emit("%s\n" % e, sys.stderr)
    except OSError as e:
        name = shown(e.filename) if e.filename else "the file"
        if e.errno == errno.ENOENT:
            emit("%s does not exist\n" % name, sys.stderr)
        elif e.errno in DENIED:
            emit("%s: permission denied (this turn may not do that here)\n" % name, sys.stderr)
        else:
            emit("%s: %s\n" % (name, e.strerror or e), sys.stderr)
    except Exception as e:
        emit("the file tool failed: %s\n" % type(e).__name__, sys.stderr)
    return 1


sys.exit(main())
`;

const authorityArg = (roleHelp) =>
  z
    .union([z.number(), z.string()])
    .optional()
    .describe(`Catalog role_id ordinal, as for run (${roleHelp || "authored catalog"}). Not a label and not a lease id.`);

const pathArg = (what) => z.string().describe(`${what}: relative to the workspace, or absolute.`);

const UNDER_LEASE =
  "It runs as run does: under the current turn's lease, judged by the policy authority, receipted, and executed in the AXIS sandbox under the turn's envelope.";

/** Each file tool: the Claude Code tool it is presented as to the policy
 *  authority, what the model is told, and its input shape. */
export function fileToolDefinitions(roleHelp = "") {
  const authority = authorityArg(roleHelp);
  return [
    {
      name: "read",
      native: "Read",
      description:
        `Read a text file. Returns numbered lines (cat -n), at most ${READ_MAX_LINES} from offset. A binary file is refused: text only. ${UNDER_LEASE}`,
      shape: {
        file_path: pathArg("The file to read"),
        offset: z.number().int().min(1).optional().describe("The line to start at, from 1."),
        limit: z.number().int().min(1).max(READ_MAX_LINES).optional().describe(`How many lines to read, at most ${READ_MAX_LINES}.`),
        authority,
      },
    },
    {
      name: "write",
      native: "Write",
      description:
        `Write a text file whole, creating it and its directories if needed. content is at most 64 KiB. Returns the change as a unified diff. A ReadOnly turn cannot write. ${UNDER_LEASE}`,
      shape: {
        file_path: pathArg("The file to write"),
        content: z.string().describe("The file's entire new content."),
        authority,
      },
    },
    {
      name: "edit",
      native: "Edit",
      description:
        `Replace old_string with new_string in a text file. old_string must occur exactly once unless replace_all is set. Returns the change as a unified diff. A ReadOnly turn cannot edit. ${UNDER_LEASE}`,
      shape: {
        file_path: pathArg("The file to edit"),
        old_string: z.string().describe("The exact text to replace."),
        new_string: z.string().describe("The text to put in its place."),
        replace_all: z.boolean().optional().describe("Replace every occurrence of old_string."),
        authority,
      },
    },
    {
      name: "glob",
      native: "Glob",
      description:
        `List files whose path under path matches a glob (**, *, ?, [abc], {a,b}), newest first. Hidden directories are skipped unless the pattern names one. ${UNDER_LEASE}`,
      shape: {
        pattern: z.string().describe("The glob, relative to path, e.g. **/*.py."),
        path: pathArg("The directory to search (default: the workspace)").optional(),
        authority,
      },
    },
    {
      name: "grep",
      native: "Grep",
      description:
        `Search text files for a regular expression (Python syntax). output_mode: files_with_matches (the default, newest first), content (matching lines) or count. Binary files and hidden files and directories are skipped. ${UNDER_LEASE}`,
      shape: {
        pattern: z.string().describe("The regular expression."),
        path: pathArg("The file or directory to search (default: the workspace)").optional(),
        glob: z.string().optional().describe("Only files whose name (or, with a /, path) matches this glob, e.g. *.py."),
        output_mode: z.enum(["content", "files_with_matches", "count"]).optional(),
        "-i": z.boolean().optional().describe("Ignore case."),
        "-n": z.boolean().optional().describe("Line numbers in content mode (default true)."),
        context: z.number().int().min(0).max(CONTEXT_MAX_LINES).optional().describe("Lines of context around each match, in content mode."),
        head_limit: z.number().int().min(1).optional().describe("At most this many output lines or files."),
        authority,
      },
    },
  ];
}

const NATIVE = Object.fromEntries(fileToolDefinitions().map((d) => [d.name, d.native]));

// The arguments each tool takes, in the order DefenseClaw's schema for its
// Claude Code counterpart lists them; nothing else is passed on.
const KEYS = {
  read: ["file_path", "offset", "limit"],
  write: ["file_path", "content"],
  edit: ["file_path", "old_string", "new_string", "replace_all"],
  glob: ["pattern", "path"],
  grep: ["pattern", "path", "glob", "output_mode", "-i", "-n", "context", "head_limit"],
};
const PATHS = new Set(["file_path", "path"]);
const SCALARS = new Set(["file_path", "path", "pattern", "glob"]);
const TEXTS = new Set(["content", "old_string", "new_string"]);
const INTEGERS = { offset: [1, Infinity], limit: [1, READ_MAX_LINES], context: [0, CONTEXT_MAX_LINES], head_limit: [1, Infinity] };
const BOOLEANS = new Set(["replace_all", "-i", "-n"]);
const OUTPUT_MODES = new Set(["content", "files_with_matches", "count"]);
const REQUIRED = { read: ["file_path"], write: ["file_path", "content"], edit: ["file_path", "old_string", "new_string"], glob: ["pattern"], grep: ["pattern"] };
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;

const refused = (text) => ({ ok: false, text: `[refused] ${text}; nothing was run\n` });

function checkArgs(name, raw) {
  const args = {};
  for (const key of KEYS[name]) {
    const value = raw?.[key];
    if (value === undefined || value === null) continue;
    if (SCALARS.has(key)) {
      if (typeof value !== "string" || !value.trim()) return `${key} must be a non-empty string`;
      if (Buffer.byteLength(value, "utf8") > SCALAR_MAX_BYTES) return `${key} is longer than ${SCALAR_MAX_BYTES} bytes`;
      if (CONTROL.test(value)) return `${key} holds a control character`;
      if (PATHS.has(key) && value.startsWith("~")) return `${key} starts with ~, which is not expanded: give it relative to the workspace or absolute`;
    } else if (TEXTS.has(key)) {
      if (typeof value !== "string") return `${key} must be a string`;
      if (Buffer.byteLength(value, "utf8") > TEXT_MAX_BYTES) {
        return `${key} is ${Buffer.byteLength(value, "utf8")} bytes, more than one call takes (${TEXT_MAX_BYTES})`;
      }
      if (value.includes("\u0000")) return `${key} holds a NUL character: the file tools write text only`;
    } else if (key in INTEGERS) {
      const [min, max] = INTEGERS[key];
      if (!Number.isInteger(value) || value < min || value > max) return `${key} must be an integer from ${min}${max === Infinity ? "" : ` to ${max}`}`;
    } else if (BOOLEANS.has(key)) {
      if (typeof value !== "boolean") return `${key} must be true or false`;
    } else if (key === "output_mode") {
      if (!OUTPUT_MODES.has(value)) return `output_mode must be one of ${[...OUTPUT_MODES].join(", ")}`;
    }
    args[key] = value;
  }
  for (const key of REQUIRED[name]) if (!(key in args)) return `${key} is required`;
  if (name === "edit") {
    if (!args.old_string) return "old_string must not be empty: write creates a file";
    if (args.old_string === args.new_string) return "old_string and new_string are the same: there is nothing to change";
  }
  if (name === "glob" && args.pattern.startsWith("/")) return "pattern is relative to path: put the directory in path";
  return args;
}

/** A shell word that stands for `s` exactly. */
export const shellQuote = (s) => `'${String(s).replaceAll("'", `'\\''`)}'`;

function heredoc(path, text) {
  const lines = new Set(text.split("\n"));
  let tag = "GAS_EOF";
  for (let i = 1; lines.has(tag); i += 1) tag = `GAS_EOF_${i}`;
  return `cat > ${shellQuote(path)} <<'${tag}'\n${text}\n${tag}`;
}

/** The shell command a person would type for the call. */
function shellForm(name, a) {
  switch (name) {
    case "read":
      return `cat -- ${shellQuote(a.file_path)}`;
    case "write":
      return heredoc(a.file_path, a.content);
    case "edit":
      return `edit ${a.replace_all ? "--all " : ""}-- ${shellQuote(a.file_path)} ${shellQuote(a.old_string)} ${shellQuote(a.new_string)}`;
    case "glob":
      return `glob -- ${shellQuote(a.pattern)} ${shellQuote(a.path ?? ".")}`;
    default: {
      const flags = ["-rn", a["-i"] ? "-i" : null, a.glob ? `--include=${shellQuote(a.glob)}` : null].filter(Boolean);
      return `grep ${flags.join(" ")} -e ${shellQuote(a.pattern)} -- ${shellQuote(a.path ?? ".")}`;
    }
  }
}

const contentDigest = (s) =>
  `sha256:${createHash("sha256").update(s, "utf8").digest("hex")} ${Buffer.byteLength(s, "utf8")} bytes`;

/** What the ledger keeps: the tool and its arguments, contents as digests. */
function auditArgv(name, a) {
  const r = (s) => redactCommand(String(s));
  switch (name) {
    case "read":
      return ["read", r(a.file_path), ...(a.offset ? [`offset=${a.offset}`] : []), ...(a.limit ? [`limit=${a.limit}`] : [])];
    case "write":
      return ["write", r(a.file_path), `content ${contentDigest(a.content)}`];
    case "edit":
      return [
        "edit",
        r(a.file_path),
        `old_string ${contentDigest(a.old_string)}`,
        `new_string ${contentDigest(a.new_string)}`,
        ...(a.replace_all ? ["replace_all"] : []),
      ];
    case "glob":
      return ["glob", r(a.pattern), r(a.path ?? ".")];
    default:
      return [
        "grep",
        r(a.pattern),
        r(a.path ?? "."),
        ...(a.glob ? [`glob=${r(a.glob)}`] : []),
        ...(a.output_mode ? [`output_mode=${a.output_mode}`] : []),
        ...["-i", "-n"].filter((k) => k in a).map((k) => `${k}=${a[k]}`),
        ...(a.context !== undefined ? [`context=${a.context}`] : []),
        ...(a.head_limit ? [`head_limit=${a.head_limit}`] : []),
      ];
  }
}

/**
 * One file tool call as unified_server.js runs it, or a refusal of arguments
 * the tool cannot take.
 * @returns {{ ok: true, tool: string, command: string, shell: string, argvRedacted: string[],
 *   admission: { tool: string, input: object, command: string } } | { ok: false, text: string }}
 *   command is what AXIS runs; shell is the call as a shell command (what the
 *   AMD rules read and an approver sees); admission is what the policy
 *   authority is asked.
 */
export function compileFileCall(name, raw) {
  if (!Object.hasOwn(KEYS, name)) return refused(`${name} is not a file tool`);
  const args = checkArgs(name, raw);
  if (typeof args === "string") return refused(args);
  const payload = deflateSync(Buffer.from(JSON.stringify({ op: name, args }), "utf8")).toString("base64");
  const command = `${PYTHON} -I -S -B -c '${FILE_TOOL_SCRIPT}' ${payload}`;
  if (Buffer.byteLength(command, "utf8") > COMMAND_MAX_BYTES) {
    return refused(`this call does not fit in one command (${COMMAND_MAX_BYTES} bytes once encoded): make it smaller`);
  }
  const shell = shellForm(name, args);
  return {
    ok: true,
    tool: name,
    command,
    shell,
    argvRedacted: auditArgv(name, args),
    admission: { tool: NATIVE[name], input: args, command: shell },
  };
}
