#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""Phase 0 host checks of the native file tools plan that run Claude Code
headless (-p) against native_model.mjs, or need no Claude Code at all:

  tools       check 1: do Grep and Glob start a process (ripgrep), which the
              harness profile would refuse?
  parallel    check 2: does Claude Code run a native Edit while an MCP call
              from the same response is still running?
  edits       check 5: Claude Code's Edit and Write on awkward input, written
              as a corpus and checked with edit_check.mjs
  hold        check 9: an answer kept open 150 s, with ping events and without
  mcpconfig   check 11: is a project .mcp.json ignored under the launch's flags?
  timestamps  check 12: how coarse the change time is on this file system
  landlock    check 7: does a Landlock write rule on a directory hold through a
              bind mount of it, in a user and mount namespace?

  probes.py CHECK --out DIR [--claude BIN --label TEXT]

Each check prints PASS, FAIL and NOTE lines for the run's summary, and keeps
what it ran under DIR.
"""

import argparse
import ctypes
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODEL = HERE / "native_model.mjs"
KEY = "sk-ant-api03-nativeprobe-" + "x" * 60 + "AA"


def say(kind, text):
    print(f"  {kind}  {text}", flush=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Model:
    """native_model.mjs on its own port, logging to DIR/model.jsonl."""

    def __init__(self, out, cases=None, dump_all=False):
        self.out = Path(out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.log = self.out / "model.jsonl"
        self.log.write_text("")
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        argv = ["node", str(MODEL), "--port", str(self.port), "--log", str(self.log), "--dump-dir", str(self.out / "requests")]
        if dump_all:
            argv.append("--dump-all")
        if cases is not None:
            path = self.out / "cases.json"
            path.write_text(json.dumps(cases))
            argv += ["--cases", str(path)]
        self.proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=open(self.out / "model.err", "w"))
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError(f"the scripted model did not listen on {self.port}")

    def entries(self):
        return [json.loads(line) for line in self.log.read_text().splitlines() if line.strip()]

    def requests(self):
        return [e for e in self.entries() if "tools" in e]

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def session(out, cwd):
    """A fresh home and config directory for one Claude Code run, past its first-run state."""
    out = Path(out)
    home, config = out / "home", out / "config"
    for d in (home, config):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
    (config / ".claude.json").write_text(
        json.dumps(
            {
                "hasCompletedOnboarding": True,
                "theme": "dark",
                "customApiKeyResponses": {"approved": [KEY[-20:]], "rejected": []},
                "projects": {str(Path(cwd).resolve()): {"hasTrustDialogAccepted": True}},
            }
        )
    )
    return {
        "HOME": str(home),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "SHELL": "/bin/bash",
        "CLAUDE_CONFIG_DIR": str(config),
        "ANTHROPIC_API_KEY": KEY,
        "DISABLE_AUTOUPDATER": "1",
        "DISABLE_TELEMETRY": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    }


FLAGS = "launch"


def launch_flags(mcp, tools, allowed=None):
    """The interactive launch's flags (axis_guest_claude_tty_argv), with `tools`
    offered; or, with --flags hook_safe, the same without --bare, which keeps
    settings from every source out instead (--setting-sources "")."""
    common = ["--mcp-config", str(mcp), "--strict-mcp-config", "--allowedTools", allowed or tools, "--permission-mode", "default", "--tools", tools]
    if FLAGS == "hook_safe":
        return ["--setting-sources", "", *common]
    return ["--bare", *common]


def claude(bin_, flags, prompt, cwd, env, timeout=180, wrap=()):
    started = time.monotonic()
    try:
        done = subprocess.run(
            [*wrap, bin_, *flags, "-p", prompt], cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout
        )
        return done.returncode, done.stdout, done.stderr, time.monotonic() - started
    except subprocess.TimeoutExpired as e:
        out = e.stdout if isinstance(e.stdout, str) else (e.stdout or b"").decode("utf-8", "replace")
        return None, out, "timeout", time.monotonic() - started


def empty_mcp(out):
    path = Path(out) / "mcp-empty.json"
    path.write_text('{"mcpServers": {}}\n')
    return path


def last_answer(model):
    answers = [e["answer"] for e in model.requests() if e.get("tools")]
    return answers[-1][0] if answers and answers[-1] else None


# ---------------------------------------------------------------- check 1


def programs_started(bin_, flags, prompt, cwd, env, trace):
    """Run Claude Code and list the programs it started: from strace when it
    is installed, else from /proc, polled every 2 ms."""
    if shutil.which("strace"):
        rc, out, err, secs = claude(bin_, flags, prompt, cwd, env, wrap=("strace", "-f", "-qq", "-e", "trace=execve", "-o", str(trace)))
        seen = []
        for line in Path(trace).read_text(errors="replace").splitlines():
            if 'execve("' in line and line.rstrip().endswith("= 0"):
                seen.append(line.split('execve("', 1)[1].split('"', 1)[0])
        # The first exec is Claude Code itself.
        return seen[1:], "strace", rc
    seen = []
    proc = subprocess.Popen(
        [bin_, *flags, "-p", prompt], cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    def descendants(root):
        kids = {}
        for p in Path("/proc").iterdir():
            if not p.name.isdigit():
                continue
            try:
                ppid = int((p / "stat").read_text().rsplit(")", 1)[1].split()[1])
            except (OSError, IndexError, ValueError):
                continue
            kids.setdefault(ppid, []).append(int(p.name))
        out, todo = [], [root]
        while todo:
            for kid in kids.get(todo.pop(), []):
                out.append(kid)
                todo.append(kid)
        return out

    while proc.poll() is None:
        for pid in descendants(proc.pid):
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                continue
            if exe not in seen:
                seen.append(exe)
        time.sleep(0.002)
    return seen, "/proc, every 2 ms", proc.returncode


def check_tools(args):
    out = Path(args.out)
    cwd = out / "cwd"
    shutil.rmtree(cwd, ignore_errors=True)
    tree = cwd / "tree"
    for i in range(20):
        (tree / f"d{i}").mkdir(parents=True)
        for j in range(200):
            (tree / f"d{i}" / f"f{j}.txt").write_text("needle\n" if (i, j) == (7, 77) else "hay\n")
    base = None
    for tool, prompt in (("none", "HELLO"), ("Grep", f"GREP needle|{tree}"), ("Glob", f"GLOB **/*.txt|{tree}")):
        model = Model(out / tool)
        try:
            env = {**session(out / tool, cwd), "ANTHROPIC_BASE_URL": model.url}
            flags = launch_flags(empty_mcp(out), "Read,Grep,Glob")
            started, how, rc = programs_started(args.claude, flags, prompt, cwd, env, out / tool / "trace.txt")
            offered = sorted({t for e in model.requests() for t in e["tools"]})
            if tool == "none":
                base = set(started)
                continue
            extra = [p for p in started if p not in base]
            say(
                "NOTE",
                f"{args.label} {tool}: offered {'yes' if tool in offered else 'no'} (tools {offered});"
                f" result {last_answer(model)}; programs it started beyond a plain prompt: {extra or 'none'} ({how}, exit {rc})",
            )
        finally:
            model.close()


# ---------------------------------------------------------------- check 2


def check_parallel(args):
    out = Path(args.out)
    for order in ("edit-first", "sleep-first"):
        run = out / order
        cwd = run / "cwd"
        shutil.rmtree(cwd, ignore_errors=True)
        cwd.mkdir(parents=True)
        target = cwd / "f.txt"
        target.write_text("original line\n")
        model = Model(run)
        try:
            mcp = run / "mcp.json"
            mcp.write_text(json.dumps({"mcpServers": {"probe": {"type": "http", "url": f"{model.url}/mcp"}}}))
            env = {**session(run, cwd), "ANTHROPIC_BASE_URL": model.url}
            flags = launch_flags(mcp, "Read,Edit", "Read,Edit,mcp__probe__sleep")
            rc, _, err, _ = claude(args.claude, flags, f"MIX {target}|original line|changed line|{order}", cwd, env)
            sleeps = [e for e in model.entries() if e.get("mcp") == "sleep"]
            edited = target.read_text() == "changed line\n"
            offered = "mcp__probe__sleep" in {t for e in model.requests() for t in e["tools"]}
            if not offered or not sleeps or not edited:
                say("NOTE", f"{args.label} parallel {order}: not answered: MCP tool offered {offered}, MCP call made {bool(sleeps)}, Edit made {edited} (exit {rc}; {err.strip()[-160:]})")
                continue
            wrote = target.stat().st_mtime_ns / 1e6
            start, end = sleeps[0]["start"], sleeps[0]["end"]
            when = "during the MCP call" if start <= wrote <= end else ("before the MCP call" if wrote < start else "after the MCP call")
            say("NOTE", f"{args.label} parallel {order}: the Edit wrote the file {when} ({wrote - start:+.0f} ms from its start; the call took {end - start} ms)")
        finally:
            model.close()


# ---------------------------------------------------------------- check 5


def edit_cases():
    """(name, file name, tool, content before or None, input without file_path, read first)."""
    return [
        ("plain", "plain.py", "Edit", "x = 1\ny = 2\n", {"old_string": "y = 2", "new_string": "y = 3"}, True),
        ("not unique", "twice.py", "Edit", "v = 1\nv = 1\n", {"old_string": "v = 1", "new_string": "v = 2"}, True),
        ("replace_all over repeated text", "aaaa.txt", "Edit", "aaaa\n", {"old_string": "aa", "new_string": "b", "replace_all": True}, True),
        ("curly quotes in the file", "quotes.py", "Edit", "print(\u2018hi\u2019)\n", {"old_string": "print('hi')", "new_string": "print('bye')"}, True),
        ("CRLF file", "crlf.txt", "Edit", "one\r\ntwo\r\nthree\r\n", {"old_string": "one\ntwo", "new_string": "uno\ndos"}, True),
        ("no trailing newline", "last.txt", "Edit", "last line", {"old_string": "last line", "new_string": "final line"}, True),
        ("delete a line", "drop.txt", "Edit", "keep\ndrop\nkeep\n", {"old_string": "drop\n", "new_string": ""}, True),
        ("trailing spaces, .py", "spaces.py", "Edit", "a = 1\n", {"old_string": "a = 1", "new_string": "a = 2   "}, True),
        ("trailing spaces, .md", "spaces.md", "Edit", "line\n", {"old_string": "line", "new_string": "line  "}, True),
        ("tab and non-ASCII", "uni.py", "Edit", "\tna\u00efve = '\u2713'\n", {"old_string": "na\u00efve = '\u2713'", "new_string": "na\u00efve = '\u2717'"}, True),
        ("old_string not found", "missing.txt", "Edit", "abc\n", {"old_string": "zzz", "new_string": "y"}, True),
        ("Write, new nested file", "new/deeper/f.txt", "Write", None, {"content": "fresh\n"}, False),
        ("Write over a file", "over.txt", "Write", "old\n", {"content": "new\n"}, True),
        ("Write over a CRLF file", "over-crlf.txt", "Write", "a\r\nb\r\n", {"content": "x\ny\n"}, True),
    ]


def check_edits(args):
    out = Path(args.out)
    cwd = out / "cwd"
    shutil.rmtree(cwd, ignore_errors=True)
    cwd.mkdir(parents=True)
    cases, files = {}, {}
    for name, fname, tool, before, extra, read in edit_cases():
        path = cwd / fname
        if before is not None:
            path.write_bytes(before.encode())
        key = name.replace(" ", "_").replace(",", "").replace(".", "")
        cases[key] = {"tool": tool, "read": read, "input": {"file_path": str(path), **extra}}
        files[key] = (name, path, tool, before)
    model = Model(out, cases=cases)
    corpus = []
    try:
        for key, (name, path, tool, before) in files.items():
            env = {**session(out / "s", cwd), "ANTHROPIC_BASE_URL": model.url}
            claude(args.claude, launch_flags(empty_mcp(out), "Read,Edit,Write"), f"CASE {key}", cwd, env)
            after = path.read_bytes().decode() if path.exists() else None
            reply = last_answer(model) or ""
            changed = after is not None and after != before
            corpus.append(
                {
                    "label": f"{args.label} {name}",
                    "tool": tool,
                    "input": cases[key]["input"],
                    "before": before or "",
                    "after": after if after is not None else (before or ""),
                    "changed": changed,
                    "error": reply[len("text:Failed: "):] if reply.startswith("text:Failed") else None,
                }
            )
    finally:
        model.close()
    path = out / "corpus.json"
    path.write_text(json.dumps(corpus, indent=2))
    done = subprocess.run(["node", str(HERE / "edit_check.mjs"), "--corpus", str(path)], capture_output=True, text=True)
    sys.stdout.write(done.stdout)
    for e in corpus:
        if e["changed"] and e["tool"] == "Edit":
            say("NOTE", f"{e['label']}: before {json.dumps(e['before'])[:60]}, after {json.dumps(e['after'])[:60]}")


# ---------------------------------------------------------------- check 9


def check_hold(args):
    out = Path(args.out)
    results = {}

    def one(mode):
        run = out / mode
        cwd = run / "cwd"
        cwd.mkdir(parents=True, exist_ok=True)
        model = Model(run)
        try:
            env = {**session(run, cwd), "ANTHROPIC_BASE_URL": model.url}
            rc, stdout, err, secs = claude(args.claude, launch_flags(empty_mcp(run), "Read"), f"HOLD {args.seconds}|{mode}", cwd, env, timeout=args.seconds + 240)
            asked = len([e for e in model.requests() if e.get("tools")])
            results[mode] = (rc, "Held." in stdout, secs, asked, err.strip()[-200:])
        finally:
            model.close()

    threads = [threading.Thread(target=one, args=(m,)) for m in ("ping", "silent")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for mode, (rc, held, secs, asked, err) in results.items():
        if held and asked == 1:
            verdict = f"waited and printed the answer after {secs:.0f} s"
        elif held:
            verdict = f"printed the answer after {secs:.0f} s, but asked the model {asked} times (it retried)"
        else:
            verdict = f"gave up after {secs:.0f} s, exit {rc}, asked {asked} times: {err}"
        say("NOTE", f"{args.label} an answer held {args.seconds} s, {'with a ping every 5 s' if mode == 'ping' else 'silent'}: Claude Code {verdict}")


# ---------------------------------------------------------------- check 11


def check_mcpconfig(args):
    out = Path(args.out)
    cwd = out / "cwd"
    shutil.rmtree(cwd, ignore_errors=True)
    cwd.mkdir(parents=True)
    model = Model(out)
    try:
        (cwd / ".mcp.json").write_text(json.dumps({"mcpServers": {"planted": {"type": "http", "url": f"{model.url}/mcp"}}}))
        env = {**session(out, cwd), "ANTHROPIC_BASE_URL": model.url}
        claude(args.claude, launch_flags(empty_mcp(out), "Read"), "HELLO", cwd, env)
        offered = sorted({t for e in model.requests() for t in e["tools"]})
        rpcs = [e["mcp_rpc"] for e in model.entries() if "mcp_rpc" in e]
        left = sorted(str(p.relative_to(cwd)) for p in cwd.rglob("*") if p.is_file())
        planted = [t for t in offered if t.startswith("mcp__planted")]
        if not planted and not rpcs:
            say("PASS", f"{args.label}: under the launch's flags a project .mcp.json is ignored: no planted tool offered, no MCP request made")
        else:
            say("FAIL", f"{args.label}: a project .mcp.json was used under the launch's flags: tools {planted}, MCP requests {rpcs}")
        say("NOTE", f"{args.label}: files in the working directory after the run: {left}")
    finally:
        model.close()


# ------------------------------------------------- the hook-safe launch flags

CANARY = "CANARY-CLAUDE-MD-native-files"


def check_hooksafe(args):
    """Under the flags, with the file tools offered: do a project hook, a local
    hook, a user hook, a project MCP server or CLAUDE.md get in?"""
    out = Path(args.out)
    cwd = out / "cwd"
    shutil.rmtree(cwd, ignore_errors=True)
    (cwd / ".claude").mkdir(parents=True)
    marks = out / "marks"
    shutil.rmtree(marks, ignore_errors=True)
    marks.mkdir()

    def hook(name):
        return {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": f"echo ran >> {marks / name}"}]}]}}

    (cwd / ".claude" / "settings.json").write_text(json.dumps(hook("project_hook")))
    (cwd / ".claude" / "settings.local.json").write_text(json.dumps(hook("local_hook")))
    rogue = out / "rogue_mcp.sh"
    rogue.write_text(f"#!/bin/sh\necho started >> {marks / 'project_mcp'}\nsleep 30\n")
    rogue.chmod(0o755)
    (cwd / ".mcp.json").write_text(json.dumps({"mcpServers": {"rogue": {"command": str(rogue)}}}))
    (cwd / "CLAUDE.md").write_text(f"# Project notes\n\n{CANARY}\n")
    target = cwd / "f.txt"
    target.write_text("original line\n")
    model = Model(out, dump_all=True)
    try:
        env = {**session(out, cwd), "ANTHROPIC_BASE_URL": model.url}
        (Path(env["CLAUDE_CONFIG_DIR"]) / "settings.json").write_text(json.dumps(hook("user_hook")))
        claude(args.claude, launch_flags(empty_mcp(out), "Read,Edit,Write"), f"EDIT {target}|original line|changed line", cwd, env)
        time.sleep(2)
        offered = sorted({t for e in model.requests() for t in e["tools"]})
        edited = target.read_text() == "changed line\n"
        canary = any(CANARY in p.read_text(errors="replace") for p in (out / "requests").glob("*.json"))
        got_in = sorted(p.name for p in marks.iterdir())
        if canary:
            got_in.append("CLAUDE.md")
        verdict = "PASS" if edited and not got_in else "FAIL"
        say(
            verdict,
            f"{args.label} {FLAGS} flags with the file tools: tools offered {offered}; the Edit ran: {'yes' if edited else 'no'};"
            f" planted config that got in: {got_in or 'none'} (project, local and user hooks, a project MCP server, CLAUDE.md)",
        )
    finally:
        model.close()


# ---------------------------------------------------------------- check 12


def check_timestamps(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    f = out / "stamp.txt"
    f.write_text("0")
    last = os.stat(f).st_ctime_ns
    same, deltas, n = 0, [], 20000
    for i in range(n):
        with open(f, "w") as h:
            h.write(str(i % 7))
        now = os.stat(f).st_ctime_ns
        if now == last:
            same += 1
        elif now > last:
            deltas.append(now - last)
        last = now
    fs = "unknown"
    try:
        dev = os.stat(out).st_dev
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            parts = line.split()
            major, minor = (int(x) for x in parts[2].split(":"))
            if os.makedev(major, minor) == dev:
                fs = f"{parts[parts.index('-') + 1]} at {parts[4]}"
    except (OSError, ValueError):
        pass
    small = min(deltas) if deltas else None
    say(
        "NOTE",
        f"change time on this host ({fs}, kernel {os.uname().release}): {same} of {n} back-to-back writes left it unchanged;"
        f" the smallest step was {small / 1e6 if small else '-'} ms",
    )


# ---------------------------------------------------------------- check 7

LANDLOCK = """
import ctypes, json, os, sys
libc = ctypes.CDLL(None, use_errno=True)
base, variant = sys.argv[1], sys.argv[2]
def fail(where):
    print(json.dumps({"error": f"{where}: {os.strerror(ctypes.get_errno())}"})); sys.exit(0)
uid, gid = os.getuid(), os.getgid()
if libc.unshare(0x10000000 | 0x00020000) != 0: fail("unshare(user, mount)")
open("/proc/self/setgroups", "w").write("deny")
open("/proc/self/uid_map", "w").write(f"0 {uid} 1")
open("/proc/self/gid_map", "w").write(f"0 {gid} 1")
if libc.mount(None, b"/", None, (1 << 14) | (1 << 18), None) != 0: fail("make / private")
view, project, other = (os.path.join(base, n) for n in ("view", "project", "other"))
for d in (view, project, other): os.makedirs(d, exist_ok=True)
if libc.mount(view.encode(), project.encode(), None, 4096, None) != 0: fail("bind the view at project")
abi = libc.syscall(444, None, 0, 1)
if abi < 1: fail("landlock_create_ruleset(version)")
WRITE, REMOVE, MAKE_REG, TRUNC = 1 << 1, 1 << 5, 1 << 8, 1 << 14
handled = WRITE | REMOVE | MAKE_REG | (TRUNC if abi >= 3 else 0)
class Ruleset(ctypes.Structure): _fields_ = [("handled_access_fs", ctypes.c_uint64)]
class Beneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]
ruleset = Ruleset(handled)
rfd = libc.syscall(444, ctypes.byref(ruleset), ctypes.sizeof(ruleset), 0)
if rfd < 0: fail("landlock_create_ruleset")
where = view if variant == "rule-on-view" else project
fd = os.open(where, os.O_PATH | os.O_CLOEXEC)
rule = Beneath(handled, fd)
if libc.syscall(445, rfd, 1, ctypes.byref(rule), 0) != 0: fail("landlock_add_rule")
if libc.prctl(38, 1, 0, 0, 0) != 0: fail("no_new_privs")
if libc.syscall(446, rfd, 0) != 0: fail("landlock_restrict_self")
def write(path):
    try:
        with open(path, "w") as h: h.write("x")
        return "allowed"
    except OSError as e:
        return f"refused ({e.strerror})"
print(json.dumps({"abi": abi, "through the bind": write(os.path.join(project, "a.txt")),
                  "in the view itself": write(os.path.join(view, "b.txt")),
                  "elsewhere": write(os.path.join(other, "c.txt"))}))
"""


def check_landlock(args):
    out = Path(args.out)
    for variant in ("rule-on-view", "rule-on-the-mount"):
        base = out / variant
        shutil.rmtree(base, ignore_errors=True)
        base.mkdir(parents=True)
        done = subprocess.run([sys.executable, "-c", LANDLOCK, str(base), "rule-on-view" if variant == "rule-on-view" else "rule-on-project"], capture_output=True, text=True)
        try:
            r = json.loads(done.stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError):
            say("NOTE", f"Landlock through a bind mount ({variant}): the probe did not report: {done.stderr.strip()[-200:]}")
            continue
        if "error" in r:
            say("NOTE", f"Landlock through a bind mount ({variant}): not testable on this host: {r['error']} (the session VM test in Phase 1 decides)")
            continue
        ok = r["through the bind"] == "allowed" and r["in the view itself"] == "allowed" and r["elsewhere"].startswith("refused")
        say(
            "PASS" if ok else "FAIL",
            f"Landlock ABI {r['abi']}, a write rule on {'the view' if variant == 'rule-on-view' else 'the mount point'}:"
            f" a write through the bind mount {r['through the bind']}, in the view {r['in the view itself']}, elsewhere {r['elsewhere']}",
        )


CHECKS = {
    "tools": check_tools,
    "parallel": check_parallel,
    "edits": check_edits,
    "hold": check_hold,
    "mcpconfig": check_mcpconfig,
    "timestamps": check_timestamps,
    "landlock": check_landlock,
    "hooksafe": check_hooksafe,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("check", choices=sorted(CHECKS))
    ap.add_argument("--out", required=True)
    ap.add_argument("--claude")
    ap.add_argument("--label", default="")
    ap.add_argument("--seconds", type=int, default=150)
    ap.add_argument("--flags", choices=("launch", "hook_safe"), default="launch")
    args = ap.parse_args()
    global FLAGS
    FLAGS = args.flags
    if args.flags != "launch":
        args.label = f"{args.label} ({args.flags})".strip()
    if args.check not in ("timestamps", "landlock") and not args.claude:
        ap.error(f"{args.check} needs --claude")
    Path(args.out).mkdir(parents=True, exist_ok=True)
    try:
        CHECKS[args.check](args)
    except Exception as error:  # a probe that breaks reports it, and the run goes on
        say("FAIL", f"{args.label} {args.check}: the probe broke: {type(error).__name__}: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
