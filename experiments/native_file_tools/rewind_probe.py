#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""Check 0a of the native file tools plan: under one set of launch flags, does
Claude Code's own interface run a native Edit, open its rewind menu, and put
the file back with "restore code"? Does "restore conversation" shorten the
history the next request carries? And what does it write while doing so?

Claude Code runs on a pseudo-terminal against native_model.mjs, which turns a
typed directive into Read and Edit calls. The probe types, presses keys and
reads the output with its escape sequences stripped. Every screen it acted on
is saved under DIR/screens, so a run that can't find a menu shows what it saw.

  rewind_probe.py --claude BIN --variant NAME --out DIR --model-url URL
                  --model-log FILE [--label TEXT] [--external | --compact]

--external changes the file after the edit, as a GAS run copied back into
the view would, before restoring the code: which content wins?
--compact runs /compact after the edit instead of rewinding, and records how
the summary request carries the edit (the model must run with --dump-all).

Writes DIR/result.json and prints one line for the run's summary: NOTE with
the findings, or FAIL when the probe itself could not run.
"""

import argparse
import fcntl
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import sys
import termios
import time
from pathlib import Path

ANSI = re.compile(
    rb"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI
    rb"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC
    rb"|\x1b[P^_X][^\x1b]*\x1b\\"  # DCS, PM, APC, SOS
    rb"|\x1b[()*+][0-9A-Za-z]"  # charset
    rb"|\x1b[@-Z\\-_=>78]"  # two-byte
)
# Terminal queries an interface may wait on, and a plain answer to each.
QUERIES = [
    (b"\x1b[6n", b"\x1b[1;1R"),
    (b"\x1b[c", b"\x1b[?1;2c"),
    (b"\x1b[>c", b"\x1b[>0;0;0c"),
    (b"\x1b[?u", b"\x1b[?0u"),
    (b"\x1b]11;?\x07", b"\x1b]11;rgb:0000/0000/0000\x07"),
    (b"\x1b]11;?\x1b\\", b"\x1b]11;rgb:0000/0000/0000\x1b\\"),
    (b"\x1b]10;?\x07", b"\x1b]10;rgb:ffff/ffff/ffff\x07"),
]
ESC, UP, ENTER, CTRL_C, CTRL_U = b"\x1b", b"\x1b[A", b"\r", b"\x03", b"\x15"
ROWS, COLS = 40, 120
ORIGINAL, CHANGED, EXTERNAL = "original line\n", "changed line\n", "external line\n"
GOVERNED = ("launch", "bare_tools", "hook_safe")


def variants(mcp):
    """The launch flags each variant runs Claude Code with. `launch` is the
    interactive launch's own (axis_guest_claude_tty_argv), with the native
    file tools allowed instead of refused."""
    allowed = ["--allowedTools", "Read,Edit,Write", "--permission-mode", "default"]
    launch = ["--bare", "--mcp-config", mcp, "--strict-mcp-config", *allowed]
    return {
        "launch": launch,
        "bare_tools": [*launch, "--tools", "Read,Edit,Write"],
        "hook_safe": ["--setting-sources", "", "--strict-mcp-config", "--mcp-config", mcp, "--tools", "Read,Edit,Write", *allowed],
        "plain": ["--allowedTools", "Read,Edit,Write"],
    }


# Claude Code draws a space as a cursor move right (2.1.121) or to a column
# (2.1.317), and a new line as a move down, so those become text before the
# rest is dropped.
CURSOR = re.compile(rb"\x1b\[([0-9;]*)([A-HJKf])")


def strip(data):
    def move(m):
        if m.group(2) == b"C":
            return b" " * int(m.group(1) or 1)
        if m.group(2) == b"G":
            return b" "
        return b"\n" if m.group(2) in b"ABEFHf" else b""

    return ANSI.sub(b"", CURSOR.sub(move, bytes(data))).decode("utf-8", "replace").replace("\r", "")


class Term:
    """Claude Code on a pseudo-terminal, and everything it has written."""

    def __init__(self, argv, env, cwd, log_path):
        pid, fd = pty.fork()
        if pid == 0:
            try:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
                os.chdir(cwd)
                os.execve(argv[0], argv, env)
            finally:
                os._exit(127)
        self.pid, self.fd = pid, fd
        self.raw = bytearray()
        self.log = open(log_path, "wb")
        self.exited = False

    def read_once(self, timeout):
        if self.exited:
            return False
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return False
        try:
            chunk = os.read(self.fd, 65536)
        except OSError:
            chunk = b""
        if not chunk:
            self.exited = True
            return False
        self.raw += chunk
        self.log.write(chunk)
        self.log.flush()
        for query, reply in QUERIES:
            if query in chunk:
                os.write(self.fd, reply)
        return True

    def settle(self, quiet, limit):
        """Read until nothing new has come for `quiet` seconds, or `limit`."""
        end = time.monotonic() + limit
        last = time.monotonic()
        while time.monotonic() < end and not self.exited:
            if self.read_once(0.2):
                last = time.monotonic()
            elif time.monotonic() - last >= quiet:
                return True
        return False

    def mark(self):
        return len(self.raw)

    def text(self, since=0):
        return strip(self.raw[since:])

    def wait_for(self, test, since, limit):
        end = time.monotonic() + limit
        while time.monotonic() < end and not self.exited:
            if test(self.text(since)):
                return True
            self.read_once(0.2)
        return test(self.text(since))

    def send(self, data):
        os.write(self.fd, data)
        self.read_once(0.05)

    def type_line(self, line):
        # A restored conversation puts its prompt back in the input; clear it.
        for _ in range(2):
            self.send(CTRL_U)
        self.settle(0.3, 2)
        self.send(line.encode())
        self.settle(0.5, 3)
        self.send(ENTER)

    def close(self):
        for _ in range(2):
            if self.exited:
                break
            try:
                self.send(CTRL_C)
            except OSError:
                break
            self.settle(0.5, 2)
        try:
            os.kill(self.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        for _ in range(30):
            done, _ = os.waitpid(self.pid, os.WNOHANG)
            if done:
                break
            time.sleep(0.1)
        else:
            try:
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass
        self.log.close()


def tree(root):
    root = Path(root)
    if not root.exists():
        return []
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() or p.is_symlink())


def model_requests(log):
    try:
        return [json.loads(line) for line in Path(log).read_text().splitlines() if line.strip()]
    except FileNotFoundError:
        return []


def texts(message):
    content = message.get("content")
    if isinstance(content, str):
        return [content]
    out = []
    for block in content if isinstance(content, list) else []:
        if block.get("type") == "text":
            out.append(block.get("text", ""))
        elif block.get("type") == "tool_result":
            inner = block.get("content")
            out += [inner] if isinstance(inner, str) else [b.get("text", "") for b in inner or [] if isinstance(b, dict)]
    return out


def told_about(dump, target):
    """What a request says about the file, beyond our own prompts."""
    try:
        body = json.loads(Path(dump).read_text())
    except (OSError, ValueError):
        return None
    said = []
    for m in body.get("messages", []):
        for text in texts(m):
            if "EDIT " in text or "HELLO" in text:
                continue
            if target.name in text or re.search(r"(?i)rewind|restor|revert", text):
                said.append(f"{m.get('role')}: {text.strip()[:200]}")
    return said


def compact_shape(dump):
    """How a request carries the earlier tool calls: as blocks, or as text."""
    body = json.loads(Path(dump).read_text())
    blocks = [b for m in body.get("messages", []) if isinstance(m.get("content"), list) for b in m["content"]]
    kinds = {}
    for b in blocks:
        kinds[b.get("type")] = kinds.get(b.get("type"), 0) + 1
    rendered = any(re.search(r"\b(Read|Edit)\(|tool_use|f\.txt", t) for m in body.get("messages", []) for t in texts(m) if "EDIT " not in t)
    system = body.get("system")
    head = system if isinstance(system, str) else " ".join(b.get("text", "") for b in system or [] if isinstance(b, dict))
    return {
        "messages": len(body.get("messages", [])),
        "tools": len(body.get("tools") or []),
        "blocks": kinds,
        "edit_rendered_as_text": rendered,
        "system_head": head.strip()[:120],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--claude", required=True)
    ap.add_argument("--variant", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--model-url", required=True)
    ap.add_argument("--model-log", required=True)
    ap.add_argument("--label", default="")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--external", action="store_true")
    mode.add_argument("--compact", action="store_true")
    args = ap.parse_args()
    label = f"{args.label} {args.variant}{' external' if args.external else ''}{' compact' if args.compact else ''}".strip()

    out = Path(args.out).resolve()
    for name in ("cwd", "config", "home", "screens"):
        shutil.rmtree(out / name, ignore_errors=True)
        (out / name).mkdir(parents=True)
    cwd, config, home, screens = out / "cwd", out / "config", out / "home", out / "screens"
    target = cwd / "f.txt"
    target.write_text(ORIGINAL)
    mcp = out / "mcp.json"
    mcp.write_text('{"mcpServers": {}}\n')
    key = "sk-ant-api03-nativeprobe-" + "x" * 60 + "AA"
    (config / ".claude.json").write_text(
        json.dumps(
            {
                "hasCompletedOnboarding": True,
                "theme": "dark",
                "customApiKeyResponses": {"approved": [key[-20:]], "rejected": []},
                "projects": {str(cwd): {"hasTrustDialogAccepted": True}},
            }
        )
    )
    flags = variants(str(mcp)).get(args.variant)
    if flags is None:
        print(f"  FAIL  {label}: unknown variant")
        return 1
    argv = [args.claude, *flags]
    env = {
        "HOME": str(home),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "TERM": "xterm-256color",
        "COLORTERM": "truecolor",
        "LANG": "C.UTF-8",
        "SHELL": "/bin/bash",
        "CLAUDE_CONFIG_DIR": str(config),
        "ANTHROPIC_BASE_URL": args.model_url,
        "ANTHROPIC_API_KEY": key,
        "DISABLE_AUTOUPDATER": "1",
        "DISABLE_TELEMETRY": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_IDE_SKIP_AUTO_INSTALL": "1",
    }
    result = {"variant": args.variant, "label": args.label, "argv": flags, "dialogs": []}
    shots = [0]

    def shot(name, since):
        shots[0] += 1
        (screens / f"{shots[0]:02d}-{name}.txt").write_text(term.text(since))

    def restored():
        return target.read_text() == ORIGINAL

    def open_rewind():
        # The menu lists earlier prompts, so our directive's text shows in it.
        def menu(text):
            return bool(re.search(r"(?i)rewind|restore|jump", text)) and "EDIT " in text

        mark = term.mark()
        term.send(ESC)
        time.sleep(0.3)
        term.send(ESC)
        if term.wait_for(menu, mark, 8):
            return "double Escape", mark
        term.send(ESC)
        term.settle(0.5, 2)
        term.send(b"/rewind")
        term.settle(0.5, 3)
        mark = term.mark()
        term.send(ENTER)
        if term.wait_for(menu, mark, 8):
            return "/rewind", mark
        return None, mark

    def choose(pattern, mark, limit=8):
        """Press the number of the option whose label matches `pattern`."""
        found = {}

        def has_option(text):
            for line in text.splitlines():
                m = re.search(r"(\d)\.\s*" + pattern, line)
                if m:
                    found["digit"] = m.group(1)
                    return True
            return False

        if not term.wait_for(has_option, mark, limit):
            return False
        term.send(found["digit"].encode())
        term.settle(1.0, 5)
        return True

    term = Term(argv, env, str(cwd), out / "terminal.raw")
    try:
        mark = term.mark()
        term.settle(2.5, 45)
        shot("start", mark)
        if term.exited:
            result["error"] = "Claude Code exited at start: " + term.text(mark)[-300:].replace("\n", " ")
        # First-run dialogs the seeded config should have skipped: recorded, then answered.
        for _ in range(4):
            if term.exited:
                break
            text = term.text(mark).lower()
            if re.search(r"do you trust|trust the files|trust this folder", text):
                result["dialogs"].append("folder trust")
            elif re.search(r"detected a custom api key|use this api key", text):
                result["dialogs"].append("api key")
            elif re.search(r"choose the text style|choose your theme|let's get started", text):
                result["dialogs"].append("theme")
            else:
                break
            mark = term.mark()
            term.send(b"1")
            term.send(ENTER)
            term.settle(1.5, 15)
            shot("dialog", mark)

        if not term.exited:
            mark = term.mark()
            term.type_line(f"EDIT {target}|{ORIGINAL.strip()}|{CHANGED.strip()}")
            end = time.monotonic() + 60
            while time.monotonic() < end and not term.exited and target.read_text() != CHANGED:
                term.read_once(0.3)
            result["edit_ran"] = target.read_text() == CHANGED
            term.settle(2.0, 30)
            shot("after-edit", mark)
            result["cwd_files_after_edit"] = [p for p in tree(cwd) if p != "f.txt"]
            result["config_files_after_edit"] = tree(config)

            how = None
            if args.compact:
                seen = len(model_requests(args.model_log))
                mark = term.mark()
                term.type_line("/compact")
                end = time.monotonic() + 90
                while time.monotonic() < end and not term.exited and len(model_requests(args.model_log)) == seen:
                    term.read_once(0.3)
                term.settle(3.0, 60)
                shot("after-compact", mark)
                dumps = [e["dump"] for e in model_requests(args.model_log)[seen:] if e.get("dump")]
                result["compact"] = [compact_shape(out / "requests" / d) for d in dumps]
            else:
                if args.external:
                    target.write_text(EXTERNAL)
                how, mark = open_rewind()
                result["rewind_menu"] = how
                shot("rewind-menu", mark)
            if how:
                # Back to before the prompt that made the edit. A "(current)"
                # entry, where the list has one, is the one selected first.
                if "current" in term.text(mark).lower():
                    term.send(UP)
                    term.settle(0.5, 2)
                mark = term.mark()
                term.send(ENTER)
                term.settle(1.0, 5)
                shot("rewind-options", mark)
                result["restore_code_option"] = choose(r"Restore code(?!\s+and)", mark)
                if result["restore_code_option"] and not restored():
                    term.send(ENTER)
                    term.settle(1.0, 5)
                result["restore_code"] = restored()
                result["after_restore"] = target.read_text()
                shot("after-restore-code", mark)
                result["config_files_after_rewind"] = tree(config)
                result["cwd_files_after_rewind"] = [p for p in tree(cwd) if p != "f.txt"]

                # Conversation: one more prompt, then rewind the conversation to
                # before the first prompt, and compare the next request's history.
                if not term.exited:
                    term.send(ESC)
                    term.settle(0.5, 2)
                    term.type_line("HELLO one")
                    term.settle(2.0, 30)
                    before = [r for r in model_requests(args.model_log) if r.get("tools")]
                    result["messages_before"] = before[-1]["messages"] if before else None
                    if before and before[-1].get("dump"):
                        result["told_after_restore"] = told_about(out / "requests" / before[-1]["dump"], target)
                    how2, mark = open_rewind()
                    shot("rewind-menu-2", mark)
                    if how2:
                        for _ in range(6):
                            term.send(UP)
                            time.sleep(0.1)
                        term.settle(0.5, 2)
                        mark = term.mark()
                        term.send(ENTER)
                        term.settle(1.0, 5)
                        shot("rewind-options-2", mark)
                        result["restore_conversation_option"] = choose(r"Restore conversation", mark)
                        shot("after-restore-conversation", mark)
                        term.send(ESC)
                        term.settle(0.5, 2)
                        term.type_line("HELLO two")
                        term.settle(2.0, 30)
                        after = [r for r in model_requests(args.model_log) if r.get("tools")]
                        result["messages_after"] = after[-1]["messages"] if after else None
    except OSError as error:
        result["error"] = f"terminal: {error}"
    finally:
        term.close()

    requests = model_requests(args.model_log)
    offered = sorted({name for r in requests for name in r.get("tools", [])})
    result["tools_offered"] = offered
    result["requests"] = len(requests)
    checkpoints = [p for p in result.get("config_files_after_edit", []) if re.search(r"(?i)history|checkpoint|snapshot", p)]
    result["checkpoint_files"] = checkpoints
    before, after = result.get("messages_before"), result.get("messages_after")
    result["conversation_shortened"] = (before is not None and after is not None and after < before) or None
    result["works"] = bool(result.get("edit_ran") and result.get("restore_code"))
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")

    if "error" in result and not result.get("edit_ran"):
        print(f"  FAIL  {label}: {result['error'][:200]}")
        return 1

    def yn(value):
        return "not tried" if value is None else ("yes" if value else "no")

    if args.compact:
        shapes = result.get("compact") or []
        print(f"  NOTE  {label}: Edit ran: {yn(result.get('edit_ran'))}; /compact sent {len(shapes)} request(s): {json.dumps(shapes)[:500]}")
        return 0
    if args.external:
        what = {
            ORIGINAL: "its content before the edit, so the outside change was overwritten",
            EXTERNAL: "the outside change, so the restore left it",
            CHANGED: "the edit",
        }.get(result.get("after_restore"), repr(result.get("after_restore")))
        print(f"  NOTE  {label}: the file was changed outside Claude Code after its edit; restore code left it with {what}")
    if result.get("told_after_restore") is not None:
        print(f"  NOTE  {label}: after the restore, the next request said about the file: {result['told_after_restore'] or 'nothing'}")
    native = [t for t in offered if t in ("Read", "Edit", "Write", "Bash", "Glob", "Grep")]
    print(
        f"  NOTE  {label}: native tools offered {native or 'none'} ({len(offered)} tools in all);"
        f" Edit ran: {yn(result.get('edit_ran'))};"
        f" rewind menu: {result.get('rewind_menu') or 'did not open'};"
        f" restore code: {yn(result.get('restore_code'))};"
        f" restore conversation shortened the history: {yn(result['conversation_shortened'])}"
        f" ({before}->{after});"
        f" checkpoint files: {len(checkpoints)};"
        f" written in the working directory: {result.get('cwd_files_after_edit') or 'nothing'};"
        f" first-run dialogs: {result['dialogs'] or 'none'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
