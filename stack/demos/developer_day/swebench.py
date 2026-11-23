#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""A SWE-bench task's pieces, for halo-demo.sh.

    swebench.py files PATCH            the files PATCH changes, one per line
    swebench.py write PATCH FILE BASE  FILE as BASE (its content at the pin;
                                       /dev/null for a new file) with PATCH's
                                       hunks applied, as a write-tool call:
                                       {"file_path", "content"}
    swebench.py score INSTANCE LOG     LOG (the test runner's output) scored as
                                       SWE-bench scores it, as JSON
    swebench.py issue INSTANCE         the problem statement's title, then its body

SWE-bench puts the test files back as they are at the base commit and applies
its test patch, after the fix. Here the patched files are built on the host
and reach the session VM through the session's write tool, so whatever the
fix did to them is replaced and the VM needs no git. score reads sympy's
bin/test --verbose (and pytest -rA's PASSED/FAILED lines): the task is
resolved when every FAIL_TO_PASS test passes and every PASS_TO_PASS test
still does.
"""
import json
import re
import sys


def hunks(patch):
    """(file, old, new) for each hunk of a unified diff."""
    out, path, cur = [], None, None
    for line in patch.splitlines(keepends=True):
        if line.startswith("diff --git "):
            path, cur = None, None
        elif line.startswith("+++ "):
            p = line[4:].strip()
            path = p[2:] if p.startswith("b/") else p
        elif line.startswith("--- "):
            continue
        elif line.startswith("@@"):
            cur = [path, [], []]
            out.append(cur)
        elif cur is not None and line[:1] in (" ", "-", "+"):
            body = line[1:]
            if line[0] != "+":
                cur[1].append(body)
            if line[0] != "-":
                cur[2].append(body)
        elif cur is not None and line.startswith("\\"):
            for side in (cur[1], cur[2]):
                if side and side[-1].endswith("\n"):
                    side[-1] = side[-1][:-1]
    return [(f, "".join(o), "".join(n)) for f, o, n in out]


def files(patch):
    return list(dict.fromkeys(f for f, _, _ in hunks(patch)))


# The session's write tool takes at most 64 KiB of content.
WRITE_MAX = 64 * 1024


def applied(patch, name, base):
    """base with patch's hunks for name applied in order, each found after
    the one before; ValueError when a hunk's lines are not there."""
    text, pos = base, 0
    for n, (f, old, new) in enumerate(hunks(patch), 1):
        if f != name:
            continue
        at = text.find(old, pos)
        if at < 0:
            raise ValueError("hunk %d of %s does not apply: its lines are not in the file" % (n, name))
        text = text[:at] + new + text[at + len(old):]
        pos = at + len(new)
    return text


SYMPY = re.compile(r"^(test_\w+)\s+(ok|F|E|f|X|s|w|Skipped)\b")
PYTEST = re.compile(r"^(PASSED|FAILED|ERROR|XFAIL|XPASS|SKIPPED)\s+\S*?::(\w+)")


def statuses(log):
    """Each test's outcome: passed, failed, or what else the runner said."""
    seen = {}
    for raw in log.splitlines():
        line = raw.strip()
        m = SYMPY.match(line)
        if m:
            seen[m.group(1)] = {"ok": "passed", "F": "failed", "E": "error", "f": "xfail", "X": "xpass"}.get(m.group(2), "skipped")
            continue
        m = PYTEST.match(line)
        if m:
            seen[m.group(2)] = m.group(1).lower()
    return seen


def score(instance, log):
    seen = statuses(log)

    def part(names):
        ok = [n for n in names if seen.get(n) == "passed"]
        return {"passed": len(ok), "of": len(names), "not_passed": {n: seen.get(n, "not run") for n in names if n not in ok}}

    f2p, p2p = part(instance["FAIL_TO_PASS"]), part(instance["PASS_TO_PASS"])
    return {"instance_id": instance["instance_id"], "resolved": not f2p["not_passed"] and not p2p["not_passed"],
            "fail_to_pass": f2p, "pass_to_pass": p2p, "tests_seen": len(seen)}


def main(argv):
    if len(argv) < 3:
        sys.exit(__doc__)
    what = argv[1]
    if what == "files":
        print("\n".join(files(open(argv[2]).read())))
    elif what == "write" and len(argv) == 5:
        try:
            content = applied(open(argv[2], encoding="utf-8", newline="").read(), argv[3],
                              open(argv[4], encoding="utf-8", newline="").read())
        except ValueError as e:
            sys.exit("swebench.py: %s" % e)
        if len(content.encode()) > WRITE_MAX:
            sys.exit("swebench.py: %s would be %d bytes, more than the write tool takes" % (argv[3], len(content.encode())))
        print(json.dumps({"file_path": argv[3], "content": content}))
    elif what == "score":
        print(json.dumps(score(json.load(open(argv[2])), open(argv[3], errors="replace").read())))
    elif what == "issue":
        text = json.load(open(argv[2]))["problem_statement"]
        title, _, body = text.partition("\n")
        print(title.strip())
        print(body.strip("\n"))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
