# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# The terminal probe halo_claude_terminal_e2e.sh starts as the harness, on a
# pty in the session VM: terminal_probe_cases.py, then this, run by the
# guest's python3 -c. Like a TUI it draws its screen again on each SIGWINCH,
# so a client that attaches (the helper signals the harness then) sees it.
# It reads one line, then exits 7 on the next SIGWINCH, printing its size.
import fcntl
import os
import select
import signal
import struct
import sys
import termios

out = sys.stdout.buffer
armed = False


def size():
    rows, cols, _, _ = struct.unpack("HHHH", fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8))
    return rows, cols


def draw():
    leader = os.getsid(0) == os.getpid()
    tty = os.ttyname(0).startswith("/dev/pts/")
    out.write(b"leader=%d tty=%d size=%dx%d\r\n" % ((leader, tty) + size()))
    for i, (seq, _) in enumerate(HOSTILE):  # noqa: F821 (terminal_probe_cases.py)
        out.write(b"H%d<" % i + seq + b">H%d\r\n" % i)
    for i, seq in enumerate(ALLOWED):  # noqa: F821
        out.write(b"P%d<" % i + seq + b">P%d\r\n" % i)
    out.write(b"\x1b[0m\x1b[?25hprobe-ready\r\n")
    out.flush()


def on_winch(*_):
    if armed:
        out.write(b"winch size=%dx%d\r\n" % size())
        out.flush()
        os._exit(7)
    draw()


signal.signal(signal.SIGWINCH, on_winch)
draw()
while True:
    select.select([0], [], [])
    line = sys.stdin.readline()
    out.write(("got:" + line.strip() + "\r\narmed\r\n").encode())
    out.flush()
    armed = True
