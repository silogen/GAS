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
// The AMD rules judge the call by the paths it touches (a read as cat of its
// file, glob and grep by the directory they search), not by what a write puts
// in the file or the text a grep looks for (shared/admission/amd_rules.js).
// An approver sees the shell command a person would type for the call (cat
// for read, a heredoc for write, grep for grep).
//
// What runs. A fixed program (FILE_TOOL_SCRIPT, python3 in isolated mode: no
// environment variables, no site packages, nothing on sys.path from the
// workspace) with the call's arguments as one base64 operand. Nothing the
// model sends is ever shell syntax, so what runs is the call that was judged.
// Inside the workspace the program follows no symlink (it opens each
// directory through the one before it), and glob and grep skip them.
//
// Hard links. A file with another hard link is the same file under a name the
// policy authority did not judge. write and edit take a file with one link
// only, because a write would change the file under every name, and grep skips
// one. read takes a file in the workspace with other names only when every
// name is in the workspace and each has been judged: the program looks through
// the workspace for them, refuses when it cannot find them all there, and
// otherwise stops with exit NAMED_EXIT and the names (alsoNamed). The gateway
// then asks the policy authority about a read of each name too, and calls again
// with them as also_named; the program returns what it read only if those are
// its names both before and after it reads, and a file in the workspace given
// a second link while it is read is refused too. A path outside the workspace
// with another hard link is refused.
//
// A path outside the workspace is opened as named, but refused when what it
// reaches is in the workspace. AXIS still decides what the call can reach.
// grep and glob stop after SEARCH_SECONDS with what they have found.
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
// The program's NAMED_EXIT and NAMES_MAX.
export const NAMED_EXIT = 3;
export const NAMES_MAX = 16;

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
import signal
import stat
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
SEARCH_SECONDS = 30
NOFOLLOW_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
CWD = os.getcwd()


class Refused(Exception):
    pass


class Late(Exception):
    pass


class Deadline:
    """At most SEARCH_SECONDS for one search: a pattern that backtracks (a nested
    repeat such as (a+)+) can run for minutes on one line. What was found by then
    is kept, and hit says the search stopped."""

    def __init__(self):
        self.hit = False
        self.searching = False

    def __enter__(self):
        signal.signal(signal.SIGALRM, self.late)
        self.searching = True
        signal.setitimer(signal.ITIMER_REAL, SEARCH_SECONDS)
        return self

    def late(self, signum, frame):
        if self.searching:
            self.searching = False
            self.hit = True
            raise Late()

    def __exit__(self, kind, value, tb):
        self.searching = False
        signal.setitimer(signal.ITIMER_REAL, 0)
        return kind is Late


def emit(text, stream):
    stream.buffer.write(text.encode("utf-8", "replace"))


def inside(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def shown(path):
    if inside(path, CWD):
        return os.path.relpath(path, CWD)
    return path


def target(raw):
    return os.path.normpath(os.path.join(CWD, raw))


def link_refusal(path):
    """Why path is refused when a symlink below the workspace is on its way, or None.
    The policy authority and the ledger see the path named, so the file touched
    has to be that path, not one a link leads to."""
    probe = CWD
    for part in os.path.relpath(path, CWD).split("/"):
        probe = os.path.join(probe, part)
        if os.path.islink(probe):
            real = os.path.realpath(path)
            if not inside(real, CWD):
                return "%s leads out of the workspace through a symlink, to %s: name that path instead" % (shown(path), real)
            if probe == path:
                return "%s is a symlink, to %s: the file tools follow none in the workspace, so name that path instead" % (shown(path), shown(real))
            return "%s goes through a symlink, %s, to %s: the file tools follow none in the workspace, so name that path instead" % (shown(path), shown(probe), shown(real))
    return None


def failed(e, path):
    """What to raise for e, met on the way to path: a refusal when a symlink or a
    directory is why, else e naming the whole path."""
    if e.errno in (errno.ELOOP, errno.ENOTDIR) and inside(path, CWD):
        why = link_refusal(path)
        if why:
            return Refused(why)
    if e.errno == errno.EISDIR:
        return Refused("%s is a directory" % shown(path))
    e.filename = path
    return e


def outside_only(fd, path):
    """fd, opened by a path outside the workspace with links followed, when what
    it reached is outside the workspace too. A link or /proc/self/cwd can lead
    back in, and there the path judged would not be the file touched."""
    try:
        real = os.readlink("/proc/self/fd/%d" % fd)
    except OSError:
        real = None
    if real is None or inside(real, CWD):
        os.close(fd)
        raise Refused("%s leads into the workspace, to %s: name that path instead" % (path, shown(real) if real else "a file it cannot name"))
    return fd


def reach(path, create):
    """An open descriptor of the directory path is in, and its last name: each
    directory below the workspace opened through the one before it, none through
    a symlink, and made on the way when create is set."""
    *dirs, leaf = os.path.relpath(path, CWD).split("/")
    fd = os.open(CWD, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in dirs:
            if create:
                try:
                    os.mkdir(part, 0o777, dir_fd=fd)
                except FileExistsError:
                    pass
            step = os.open(part, NOFOLLOW_DIR, dir_fd=fd)
            os.close(fd)
            fd = step
    except OSError as e:
        os.close(fd)
        raise failed(e, path)
    return fd, leaf


def opened(path, flags):
    """A descriptor of path. Below the workspace no symlink is followed, the last
    name included; a path outside it is opened as named, and AXIS decides what it
    reaches, so long as that is not in the workspace."""
    if not inside(path, CWD) or path == CWD:
        try:
            fd = os.open(path, flags)
        except OSError as e:
            raise failed(e, path)
        return fd if path == CWD else outside_only(fd, path)
    fd, leaf = reach(path, False)
    try:
        return os.open(leaf, flags | os.O_NOFOLLOW, dir_fd=fd)
    except OSError as e:
        raise failed(e, path)
    finally:
        os.close(fd)


def opened_for_write(path):
    """A descriptor of path for reading and writing, and whether it was made now,
    with its directories made on the way; as opened() for what is followed."""
    if not inside(path, CWD) or path == CWD:
        # Where the name leads is judged before anything is opened to read or
        # write: AXIS may refuse those opens, and its refusal would hide this one.
        if path != CWD:
            try:
                os.close(outside_only(os.open(path, os.O_PATH), path))
            except OSError:
                pass
        parent = os.path.dirname(path)
        real = os.path.realpath(parent)
        if inside(real, CWD):
            raise Refused("%s leads into the workspace, to %s: name that path instead" % (path, shown(os.path.join(real, os.path.basename(path)))))
        if not os.path.isdir(parent):
            os.makedirs(parent)
        try:
            pfd = outside_only(os.open(parent, os.O_RDONLY | os.O_DIRECTORY), parent)
        except OSError as e:
            raise failed(e, path)
        leaf = os.path.basename(path)
        try:
            try:
                return os.open(leaf, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o666, dir_fd=pfd), True
            except FileExistsError:
                return outside_only(os.open(leaf, os.O_RDWR | os.O_NONBLOCK, dir_fd=pfd), path), False
        except OSError as e:
            raise failed(e, path)
        finally:
            os.close(pfd)
    fd, leaf = reach(path, True)
    try:
        try:
            return os.open(leaf, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666, dir_fd=fd), True
        except FileExistsError:
            return os.open(leaf, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd), False
    except OSError as e:
        raise failed(e, path)
    finally:
        os.close(fd)


WRITE_LINKS = "a write through one changes the file under all of them, so the file tools change a file with one link only"
READ_LINKS = "the path judged is one name of a file that has others, so the file tools read a file outside the workspace with one link only"
NAMES_MAX = 16
NAMED_EXIT = 3


def one_link(st, path, why=WRITE_LINKS):
    """A regular file with one link only: a hard link is the file under another
    name, which the policy authority never judged, and a write would change it
    under every name."""
    if inside(path, CWD) and not stat.S_ISREG(st.st_mode):
        raise Refused("%s is not a regular file" % shown(path))
    if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
        raise Refused("%s has %d hard links: %s" % (shown(path), st.st_nlink, why))


class Named(Exception):
    """The file read has other names, every one of them in the workspace, that
    the policy authority has yet to judge."""

    def __init__(self, path, names):
        Exception.__init__(self, "%s is also named %s: each name is judged as a read of it before the file is read" % (shown(path), ", ".join(names)))
        self.names = names


def every_name(fd, st, path, during="while the workspace was looked through"):
    """The other names of the file open as fd (at path, in the workspace), sorted
    and relative to the workspace: every entry below the workspace is looked at,
    no symlink followed. Refused when a name is not in the workspace, or when the
    look cannot show that every name was found."""
    name = shown(path)
    found = []
    unread = []
    seen = 0
    top = os.open(CWD, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with Deadline() as deadline:
            for root, dirs, files, rootfd in os.fwalk(".", dir_fd=top, onerror=unread.append):
                for entry in files:
                    seen += 1
                    if seen > VISIT_MAX:
                        break
                    try:
                        other = os.stat(entry, dir_fd=rootfd, follow_symlinks=False)
                    except OSError as e:
                        unread.append(e)
                        continue
                    if other.st_ino == st.st_ino and other.st_dev == st.st_dev:
                        found.append(os.path.normpath(os.path.join(root, entry)))
                if seen > VISIT_MAX:
                    break
    finally:
        os.close(top)
    why = None
    if unread:
        why = "an entry in it could not be read"
    elif seen > VISIT_MAX:
        why = "it holds more than %d files" % VISIT_MAX
    elif deadline.hit:
        why = "looking took more than %d s" % SEARCH_SECONDS
    if why:
        raise Refused("%s has %d hard links, and the workspace could not be looked through for them all (%s): the file tools read a file with another name only when every name is found in the workspace" % (name, st.st_nlink, why))
    now = os.fstat(fd).st_nlink
    if now != st.st_nlink or name not in found or len(found) > now:
        raise Refused("the hard links of %s changed %s: read it again" % (name, during))
    if len(found) < now:
        raise Refused("%s has %d hard links, and only %d of them are in the workspace: the file tools read a file with another name only when every name is in the workspace" % (name, now, len(found)))
    if len(found) > NAMES_MAX:
        raise Refused("%s has %d hard links: the file tools read a file with at most %d names" % (name, len(found), NAMES_MAX))
    return sorted(n for n in found if n != name)


def judged_names(fd, st, path, a, after=None):
    """A read of a file in the workspace with other names goes ahead only once
    every name has been judged: the first call stops with the names, and the
    gateway asks the policy authority about each before it calls again with
    them as also_named. They have to be the names the file has now, and still
    once it has been read, or what was read goes nowhere."""
    names = every_name(fd, st, path, *([after] if after else []))
    judged = a.get("also_named")
    if judged is None:
        raise Named(path, names)
    if sorted(judged) != names:
        raise Refused("the names of %s changed %s: read it again" % (shown(path), after or "after they were judged"))


def encode(text):
    return text.encode("utf-8", "surrogateescape")


def text_only(args):
    """A lone surrogate is not text, and would be written as other bytes than the
    digest the ledger keeps of the call describes."""
    for key, value in args.items():
        if isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                raise Refused("%s holds a lone surrogate, which is not text: the file tools take text only" % key)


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


def lines_held(f):
    """Each line of f, cut past what read shows: the rest of a longer line is read
    by and dropped, so a file with no newline is never held whole."""
    while True:
        raw = f.readline(LINE_CHARS * 4 + 4)
        if not raw:
            return
        rest = raw
        while rest and not rest.endswith(b"\n"):
            rest = f.readline(1 << 16)
        yield raw


def op_read(a):
    path = target(a["file_path"])
    name = shown(path)
    fd = opened(path, os.O_RDONLY | os.O_NONBLOCK)
    st = os.fstat(fd)
    if stat.S_ISDIR(st.st_mode) or (inside(path, CWD) and not stat.S_ISREG(st.st_mode)):
        os.close(fd)
        raise Refused("%s is a directory: use glob to list it" % name if stat.S_ISDIR(st.st_mode) else "%s is not a regular file" % name)
    linked = inside(path, CWD) and st.st_nlink > 1
    try:
        if linked:
            judged_names(fd, st, path, a)
        else:
            one_link(st, path, READ_LINKS)
    except Exception:
        os.close(fd)
        raise
    start = a.get("offset") or 1
    count = a.get("limit") or READ_LINES
    out = Lines()
    seen = 0
    resume = None
    with os.fdopen(fd, "rb") as f:
        if b"\0" in f.read(HEAD_BYTES):
            raise Refused("%s is not a text file: read returns text only" % name)
        f.seek(0)
        for number, raw in enumerate(lines_held(f), 1):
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
        if linked:
            judged_names(f.fileno(), st, path, a, "while it was read")
        elif inside(path, CWD) and os.fstat(f.fileno()).st_nlink > 1:
            raise Refused("%s was given another hard link while it was read: read it again" % name)
    if not out.parts:
        if seen == 0:
            return "%s is empty.\n" % name
        return "%s has %d lines: offset %d is past its end.\n" % (name, seen, start)
    text = out.text()
    if resume:
        text += "[more lines follow: read again with offset=%d]\n" % resume
    return text


def held(f, st, name):
    """What f held before a write, for the diff, or why there is none."""
    if not stat.S_ISREG(st.st_mode):
        return "%s is not a regular file" % name
    try:
        f.seek(0)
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
    data = a["content"].encode("utf-8")
    fd, created = opened_for_write(path)
    with os.fdopen(fd, "r+b") as f:
        st = os.fstat(fd)
        one_link(st, path)
        before = b"" if created else held(f, st, name)
        if stat.S_ISREG(st.st_mode):
            f.seek(0)
            f.truncate()
        f.write(data)
    summary = "%s %s (%d bytes)." % ("Created" if created else "Replaced", name, len(data))
    return changed(summary, name, before, data, created=created)


def op_edit(a):
    path = target(a["file_path"])
    name = shown(path)
    old = a["old_string"]
    new = a["new_string"]
    if not old or old == new:
        raise Refused("old_string must be non-empty and differ from new_string")
    with os.fdopen(opened(path, os.O_RDWR | os.O_NONBLOCK), "r+b") as f:
        one_link(os.fstat(f.fileno()), path)
        data = f.read(DIFF_BYTES + 1)
        if len(data) > DIFF_BYTES:
            raise Refused("%s is larger than %d MiB: edit changes smaller files" % (name, DIFF_BYTES >> 20))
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
        f.seek(0)
        f.truncate()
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


def walk(fd, base, hidden, stopped):
    """Each regular file under the directory open as fd (at base): its path, its
    stat, and the open directory and name to read it by. os.fwalk opens each
    directory through the one before it and checks it is the one it listed, so
    no symlink is followed; none is listed either."""
    visited = 0
    for root, dirs, files, rootfd in os.fwalk(".", dir_fd=fd):
        dirs[:] = sorted(d for d in dirs if d != ".git" and (hidden or not d.startswith(".")))
        for name in sorted(files):
            if not hidden and name.startswith("."):
                continue
            try:
                st = os.stat(name, dir_fd=rootfd, follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            visited += 1
            if visited > VISIT_MAX:
                stopped.append(True)
                return
            yield os.path.normpath(os.path.join(base, root, name)), st, rootfd, name


def newest_first(found):
    return [path for path, mtime in sorted(found, key=lambda pm: (-pm[1], pm[0]))]


def contents(fd, name):
    """The bytes of the regular file name in the directory open as fd, opened with
    no symlink followed (with no name, the file fd itself), or None when it is not
    one, is larger than grep reads, or cannot be read."""
    try:
        own = name is not None
        if own:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            os.lseek(fd, 0, os.SEEK_SET)
            chunks = []
            size = 0
            while size <= GREP_FILE_BYTES:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    return b"".join(chunks)
                chunks.append(chunk)
                size += len(chunk)
            return None
        finally:
            if own:
                os.close(fd)
    except OSError:
        return None


def searched(base, what):
    """The directory or file a search starts at, open, with its stat."""
    fd = opened(base, os.O_RDONLY | os.O_NONBLOCK)
    st = os.fstat(fd)
    if not (stat.S_ISDIR(st.st_mode) or (what == "grep" and stat.S_ISREG(st.st_mode))):
        os.close(fd)
        raise Refused("%s is not a directory" % shown(base))
    return fd, st


STOPPED_LATE = "[stopped after %d s: simplify the pattern or narrow the path]\n" % SEARCH_SECONDS


def op_glob(a):
    pattern = a["pattern"]
    base = target(a.get("path") or ".")
    fd, _ = searched(base, "glob")
    stopped = []
    hits = []
    try:
        rx = glob_regex(pattern)
        hidden = pattern.startswith(".") or "/." in pattern
        with Deadline() as deadline:
            for path, st, _, _ in walk(fd, base, hidden, stopped):
                if rx.match(os.path.relpath(path, base)):
                    hits.append((path, st.st_mtime))
    finally:
        os.close(fd)
    out = Lines()
    for path in newest_first(hits)[:LIST_MAX]:
        if not out.add(shown(path)):
            break
    text = out.text() or "No files match %s in %s.\n" % (pattern, "the workspace" if base == CWD else shown(base))
    if len(hits) > len(out.parts):
        text += "[%d more files: narrow the pattern or the path]\n" % (len(hits) - len(out.parts))
    if stopped:
        text += "[stopped after %d files: narrow the path]\n" % VISIT_MAX
    if deadline.hit:
        text += STOPPED_LATE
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
    fd, st = searched(base, "grep")
    stopped = []
    out = Lines()
    listed = []
    linked = 0
    try:
        files = [(base, st, fd, None)] if stat.S_ISREG(st.st_mode) else walk(fd, base, False, stopped)
        with Deadline() as deadline:
            for path, st, dirfd, filename in files:
                if only is not None:
                    key = os.path.relpath(path, base) if by_path and path != base else os.path.basename(path)
                    if not only.match(key):
                        continue
                if st.st_nlink > 1:
                    linked += 1
                    continue
                if st.st_size > GREP_FILE_BYTES:
                    continue
                data = contents(dirfd, filename)
                if data is None or b"\0" in data[:HEAD_BYTES]:
                    continue
                lines = data.decode("utf-8", "replace").split("\n")
                if lines and lines[-1] == "":
                    lines.pop()
                hits = [i for i, line in enumerate(lines) if rx.search(line)]
                if not hits:
                    continue
                name = shown(path)
                if mode == "files_with_matches":
                    listed.append((path, st.st_mtime))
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
    finally:
        os.close(fd)
    for path in newest_first(listed)[:head or None]:
        out.add(shown(path))
    text = out.text() or "No matches.\n"
    if out.full:
        text += "[output truncated: narrow the search, or set head_limit]\n"
    if linked:
        text += "[skipped %d file%s with another hard link: read %s by name]\n" % (linked, "" if linked == 1 else "s", "it" if linked == 1 else "them")
    if stopped:
        text += "[stopped after %d files: narrow the path]\n" % VISIT_MAX
    if deadline.hit:
        text += STOPPED_LATE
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
        text_only(args)
        emit(op(args), sys.stdout)
        return 0
    except Named as e:
        emit("%s\n" % json.dumps({"also_named": e.names}), sys.stdout)
        emit("%s\n" % e, sys.stderr)
        return NAMED_EXIT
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
    .describe(
      `As for run: leave it out to act with this turn's own authority, or give a catalog row's role_id ordinal or its exact label (${roleHelp || "authored catalog"}) ` +
        "to act as that row. Not a lease id.",
    );

const pathArg = (what) =>
  z.string().describe(`${what}: relative to the workspace, or absolute. The workspace is each call's current directory, not the harness's own working directory.`);

const UNDER_LEASE =
  "It runs as run does: under the current turn's lease, judged by the policy authority, receipted, and executed in the AXIS sandbox under the turn's envelope.";

/** Each file tool: the Claude Code tool it is presented as to the policy
 *  authority, whether it only reads (readOnlyHint), what the model is told,
 *  and its input shape. */
export function fileToolDefinitions(roleHelp = "") {
  const authority = authorityArg(roleHelp);
  return [
    {
      name: "read",
      native: "Read",
      readOnly: true,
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
      readOnly: false,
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
      readOnly: false,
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
      readOnly: true,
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
      readOnly: true,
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
    // A lone surrogate is not text: the ledger's digest of the call would
    // describe other bytes than the program writes.
    if (typeof value === "string" && !value.isWellFormed()) return `${key} holds a lone surrogate, which is not text: the file tools take text only`;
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

/** Why `names`, as the program reported them, cannot be judged, or null. */
function namesProblem(names) {
  if (!Array.isArray(names) || names.length === 0 || names.length >= NAMES_MAX) return "the file's other names are not a list the gateway can judge";
  for (const n of names) {
    if (typeof n !== "string" || !n || !n.isWellFormed() || CONTROL.test(n) || Buffer.byteLength(n, "utf8") > SCALAR_MAX_BYTES) {
      return "one of the file's other names is not a path the policy authority can be asked about";
    }
    if (n.startsWith("/") || n.split("/").some((part) => part === ".." || part === "." || part === "")) {
      return "one of the file's other names is not a path in the workspace";
    }
  }
  return null;
}

/** The other names of the file a read stopped at, when the program stopped
 *  for them to be judged (NAMED_EXIT), else null. */
export function alsoNamed(out) {
  const result = out?.ran === true ? out.result : null;
  if (!result || result.code !== NAMED_EXIT || result.timedOut) return null;
  try {
    const names = JSON.parse(String(result.stdoutRaw || result.stdout || "").split("\n")[0])?.also_named;
    return Array.isArray(names) ? names : null;
  } catch {
    return null;
  }
}

/**
 * What the policy engines are asked about one of Claude Code's own file calls
 * (Read, Write, Edit) the gateway holds, as about the file tool it stands
 * for: the same arguments, shell form and ledger argv. It runs no command, so
 * no command's size limit applies. Null for a call missing what it needs.
 * @returns {{ tool: string, input: object, command: string, argvRedacted: string[] } | null}
 */
export function nativeAdmission(nativeName, raw) {
  const name = Object.keys(NATIVE).find((key) => NATIVE[key] === nativeName);
  if (!name || !["read", "write", "edit"].includes(name)) return null;
  const args = Object.fromEntries(KEYS[name].filter((key) => raw?.[key] !== undefined && raw?.[key] !== null).map((key) => [key, raw[key]]));
  if (REQUIRED[name].some((key) => typeof args[key] !== "string")) return null;
  return { tool: nativeName, input: args, command: shellForm(name, args), argvRedacted: auditArgv(name, args) };
}

/**
 * One file tool call as unified_server.js runs it, or a refusal of arguments
 * the tool cannot take.
 * @param {{ alsoNamed?: string[] }} [opts]  For a read again after alsoNamed:
 *   the file's other names, each judged as a read of its own (also), and
 *   passed to the program, which reads only if they are still its names.
 * @returns {{ ok: true, tool: string, command: string, shell: string, argvRedacted: string[],
 *   admission: { tool: string, input: object, command: string },
 *   also: { tool: string, input: object, command: string, argvRedacted: string[] }[] } | { ok: false, text: string }}
 *   command is what AXIS runs; shell is the call as a shell command (what the
 *   AMD rules read and an approver sees); admission is what the policy
 *   authority is asked, and also what it is asked besides.
 */
export function compileFileCall(name, raw, { alsoNamed: names = null } = {}) {
  if (!Object.hasOwn(KEYS, name)) return refused(`${name} is not a file tool`);
  const args = checkArgs(name, raw);
  if (typeof args === "string") return refused(args);
  const also = [];
  if (names !== null) {
    const problem = name === "read" ? namesProblem(names) : "only read takes a file's other names";
    if (problem) return refused(problem);
    for (const n of names) {
      also.push({ tool: NATIVE.read, input: { file_path: n }, command: shellForm("read", { file_path: n }), argvRedacted: auditArgv("read", { file_path: n }) });
    }
  }
  const sent = names === null ? args : { ...args, also_named: names };
  const payload = deflateSync(Buffer.from(JSON.stringify({ op: name, args: sent }), "utf8")).toString("base64");
  const command = `${PYTHON} -I -S -B -c '${FILE_TOOL_SCRIPT}' ${payload}`;
  if (Buffer.byteLength(command, "utf8") > COMMAND_MAX_BYTES) {
    return refused(`this call does not fit in one command (${COMMAND_MAX_BYTES} bytes once encoded): make it smaller`);
  }
  const own = shellForm(name, args);
  return {
    ok: true,
    tool: name,
    command,
    shell: names === null ? own : `${own} ${names.map(shellQuote).join(" ")}`,
    argvRedacted: [...auditArgv(name, args), ...(names ?? []).map((n) => `also_named=${redactCommand(n)}`)],
    admission: { tool: NATIVE[name], input: args, command: own },
    also,
  };
}
