#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""A scripted terminal: runs a command on a pty of a given size, plays steps
against what it draws, and keeps every byte it drew.

  terminal_drive.py --rows 40 --cols 120 --log out.bin --steps steps.json -- CMD ARGS...

steps.json is a list of steps, each one of:
  {"expect": REGEX, "timeout": SECONDS}     wait until the output matches
  {"send": TEXT}                            type TEXT ("\\r" is Enter, "\\u0000" Ctrl-Space)
  {"resize": [ROWS, COLS]}                  resize the pty: the command gets SIGWINCH
  {"wait": SECONDS}                         keep reading what it draws, then go on
  {"answer": [[REGEX, TEXT], ...], "until": REGEX, "timeout": SECONDS}
                                            while waiting for `until`, type TEXT each
                                            time its REGEX matches output not seen yet
  {"check": [CMD...], "code": N, "output": REGEX, "retry": SECONDS}
                                            run CMD alongside, off the pty, and check
                                            its exit code and what it printed; with
                                            retry, again every 2s until it passes
  {"exit": CODE, "timeout": SECONDS}        wait for the command to exit (CODE null: any)
  {"choose": REGEX, "timeout": SECONDS}     wait for a numbered option "N. <REGEX>" and
                                            type its N (the last one drawn)
  {"send_if": [REGEX, TEXT], "within": N}   type TEXT if the last N characters shown
                                            (default 3000) match REGEX, else go on
The output is matched as the text it shows: a cursor-forward counts as its
spaces, which is how some TUIs draw them, and any other control sequence as
nothing. Each step is printed as it runs; the first one that fails ends the
run with exit 1, and the log keeps every byte as it was drawn.
"""

import argparse
import fcntl
import json
import os
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time


CURSOR_FORWARD = re.compile(r"\x1b\[(\d*)C")
SEQUENCE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]*[0-~]")


def screen_text(raw):
    """What `raw` shows as text: cursor-forwards as spaces, other sequences dropped."""
    spaced = CURSOR_FORWARD.sub(lambda m: " " * max(1, int(m.group(1) or 1)), raw)
    return SEQUENCE.sub("", spaced)


def set_size(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


class Terminal:
    def __init__(self, argv, rows, cols):
        pid, fd = pty.fork()
        if pid == 0:
            set_size(0, rows, cols)
            try:
                os.execvp(argv[0], argv)
            finally:
                os._exit(127)
        self.pid, self.fd = pid, fd
        self.out = bytearray()
        self.status = None

    def pump(self, seconds):
        """Read what the command draws for up to `seconds`."""
        end = time.monotonic() + seconds
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return
            ready, _, _ = select.select([self.fd], [], [], min(left, 0.1))
            if ready:
                try:
                    chunk = os.read(self.fd, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    self.reap(block=True)
                    return
                self.out += chunk
            self.reap()
            if self.status is not None and not ready:
                return

    def reap(self, block=False):
        if self.status is None:
            pid, status = os.waitpid(self.pid, 0 if block else os.WNOHANG)
            if pid:
                self.status = os.waitstatus_to_exitcode(status)

    def text(self, start=0):
        return self.out[start:].decode("utf-8", errors="replace")

    def screen(self):
        return screen_text(self.text())

    def send(self, data):
        os.write(self.fd, data.encode("utf-8"))


def check(step, timeout):
    done = subprocess.run(step["check"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    said = done.stdout + done.stderr
    print(f"[drive]   exit {done.returncode}: {said.strip()[:300]}", flush=True)
    if "code" in step and done.returncode != step["code"]:
        return f"{step['check'][0]} exited {done.returncode}, not {step['code']}"
    if "output" in step and not re.search(step["output"], said):
        return f"{step['check'][0]} did not say {step['output']!r}"
    return None


def run(term, steps):
    for n, step in enumerate(steps, 1):
        label = json.dumps(step)[:160]
        print(f"[drive] step {n}: {label}", flush=True)
        timeout = float(step.get("timeout", 30))
        if "expect" in step:
            pattern = re.compile(step["expect"])
            end = time.monotonic() + timeout
            while not pattern.search(term.screen()):
                if time.monotonic() > end or term.status is not None:
                    return f"step {n}: no {step['expect']!r} after {timeout}s (exit {term.status})"
                term.pump(0.2)
        elif "send" in step:
            term.send(step["send"])
            term.pump(0.1)
        elif "resize" in step:
            rows, cols = step["resize"]
            set_size(term.fd, rows, cols)
            term.pump(0.1)
        elif "wait" in step:
            term.pump(float(step["wait"]))
        elif "answer" in step:
            answers = [(re.compile(p), t, [0]) for p, t in step["answer"]]
            until = re.compile(step["until"])
            end = time.monotonic() + timeout
            while not until.search(term.screen()):
                if time.monotonic() > end or term.status is not None:
                    return f"step {n}: no {step['until']!r} after {timeout}s (exit {term.status})"
                screen = term.screen()
                for pattern, reply, seen in answers:
                    m = pattern.search(screen, seen[0])
                    if m:
                        seen[0] = m.end()
                        print(f"[drive]   answering {pattern.pattern!r}", flush=True)
                        term.send(reply)
                term.pump(0.3)
        elif "check" in step:
            end = time.monotonic() + float(step.get("retry", 0))
            while True:
                failed = check(step, timeout)
                if not failed or time.monotonic() > end:
                    break
                term.pump(2)
            if failed:
                return f"step {n}: {failed}"
        elif "exit" in step:
            end = time.monotonic() + timeout
            while term.status is None:
                if time.monotonic() > end:
                    return f"step {n}: still running after {timeout}s"
                term.pump(0.2)
            if step["exit"] is not None and term.status != step["exit"]:
                return f"step {n}: exited {term.status}, not {step['exit']}"
        elif "choose" in step:
            option = re.compile(r"(\d)\.\s*(?:" + step["choose"] + ")")
            end = time.monotonic() + timeout
            while not option.search(term.screen()):
                if time.monotonic() > end or term.status is not None:
                    return f"step {n}: no option {step['choose']!r} after {timeout}s (exit {term.status})"
                term.pump(0.2)
            digit = list(option.finditer(term.screen()))[-1].group(1)
            print(f"[drive]   choosing {digit}", flush=True)
            term.send(digit)
            term.pump(0.1)
        elif "send_if" in step:
            pattern, reply = step["send_if"]
            if re.search(pattern, term.screen()[-int(step.get("within", 3000)):]):
                print(f"[drive]   {pattern!r} is there: typing", flush=True)
                term.send(reply)
                term.pump(0.1)
        else:
            return f"step {n}: unknown step {label}"
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=40)
    parser.add_argument("--cols", type=int, default=120)
    parser.add_argument("--log", required=True)
    parser.add_argument("--steps", required=True)
    parser.add_argument("argv", nargs="+")
    args = parser.parse_args()
    with open(args.steps, encoding="utf-8") as f:
        steps = json.load(f)
    term = Terminal(args.argv, args.rows, args.cols)
    try:
        failed = run(term, steps)
    finally:
        term.pump(0.3)
        with open(args.log, "wb") as f:
            f.write(term.out)
        if term.status is None:
            try:
                os.kill(term.pid, 15)
            except ProcessLookupError:
                pass
    if failed:
        print(f"[drive] FAIL {failed}", flush=True)
        tail = term.screen()[-1500:]
        print("[drive] last screen text: " + json.dumps(tail), flush=True)
        sys.exit(1)
    print(f"[drive] all {len(steps)} steps passed (exit {term.status})", flush=True)


if __name__ == "__main__":
    main()
