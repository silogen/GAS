#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Join the Claude Code hook stream to the ledger on tool_use_id.

  dc_join.py <ledger.db | events.ndjson> <hook spool | hook_events.ndjson> [--expect d2.json] [--md]
  dc_join.py --latest <hook spool>

One row per axis.toolcall: the connector's AMD verdict and decision, what AXIS
did, and DefenseClaw's verdict from the hook record with the same tool_use_id.
--expect checks each scripted session against its turns file and prints PASS
or FAIL lines; --md prints the table as markdown. --latest prints the last
version of every spooled hook event, in first-spooled order, as readers see it.
"""
import json
import sqlite3
import sys


def latest(path):
    seen = {}
    for line in open(path):
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict) and isinstance(e.get("event_id"), str):
            seen[e["event_id"]] = e
    return list(seen.values())


def ledger_events(path):
    if path.endswith(".db"):
        db = sqlite3.connect(path)
        rows = [json.loads(d) for (d,) in db.execute("select data from events order by id")]
        db.close()
        return rows
    return [json.loads(l) for l in open(path) if l.strip()]


def amd(e):
    eng = (e.get("admission") or {}).get("engine") or {}
    return eng.get("verdict") or "-", ",".join(eng.get("rule_ids") or [])


def axis(e):
    if e.get("outcome") == "not_run":
        return "not_run"
    code = e.get("exit_code")
    if code is None:
        code = (e.get("result") or {}).get("exit")
    return "ok" if code == 0 else f"exit {code}"


def defenseclaw(h):
    if h is None:
        return "no hook record", ""
    eng = h.get("engine")
    if not eng:
        return "none", ""
    if not eng.get("reachable"):
        return "unreachable", eng.get("reason") or ""
    return eng.get("verdict"), f'{eng.get("severity")} {",".join(eng.get("rule_ids") or [])}'.strip()


def rows(events, hooks):
    by_id = {}
    for h in hooks:
        hid = (h.get("harness") or {}).get("tool_use_id")
        if hid is not None:
            by_id.setdefault(hid, h)
    out = []
    for e in events:
        if e.get("event") != "axis.toolcall":
            continue
        tid = (e.get("harness") or {}).get("tool_use_id")
        h = by_id.get(tid)
        argv = (e.get("command") or {}).get("argv_redacted") or []
        dc, dc_detail = defenseclaw(h)
        out.append({
            "session": (e.get("identity") or {}).get("session"),
            "tool_use_id": tid,
            "command": argv[-1] if argv else "",
            "amd": amd(e),
            "decision": e.get("decision"),
            "axis": axis(e),
            "dc": dc,
            "dc_detail": dc_detail,
            "same_argv": h is not None and (h.get("command") or {}).get("argv_redacted") == argv,
            "same_trace": h is not None and h.get("trace_id") == e.get("trace_id"),
        })
    joined = {r["tool_use_id"] for r in out if r["tool_use_id"] is not None}
    orphans = [h for h in hooks if (h.get("harness") or {}).get("tool_use_id") not in joined]
    return out, orphans


def check(table, orphans, expect):
    ok = True

    def say(good, msg):
        nonlocal ok
        ok = ok and good
        print(f"  {'PASS' if good else 'FAIL'} {msg}")

    say(all(r["dc"] != "no hook record" for r in table), "every axis.toolcall has a hook record")
    say(not orphans, f"every hook record has an axis.toolcall ({len(orphans)} without)")
    say(all(r["same_argv"] for r in table if r["dc"] != "no hook record"),
        "the hook and the ledger record the same redacted command")
    say(all(r["same_trace"] for r in table if r["dc"] != "no hook record"),
        "the hook record is in the same trace as its axis.toolcall")
    for s in expect.get("sessions", []):
        got = [r for r in table if r["session"] == s["session"]]
        want = s.get("commands")
        if want is None:
            say(len(got) > 0, f'{s["session"]}: {len(got)} tool call(s) from the model')
            continue
        say(len(got) == len(want), f'{s["session"]}: {len(got)} of {len(want)} scripted calls recorded')
        for r, w in zip(got, want):
            for key, val in (("amd", r["amd"][0]), ("defenseclaw", r["dc"]), ("axis", r["axis"])):
                if key in w and w[key] != val:
                    say(False, f'{s["session"]}: {w["run"][:60]!r} {key}={val}, expected {w[key]}')
    print("  PASS" if ok else "  FAIL", "all checks" if ok else "see above")
    return ok


def show(table, md):
    head = ["#", "command (redacted)", "AMD rules", "connector", "AXIS", "DefenseClaw (hook)"]
    if md:
        print("| " + " | ".join(head) + " |")
        print("|" + "---|" * len(head))
    for i, r in enumerate(table, 1):
        cmd = r["command"].replace("\n", "\\n")
        cmd = cmd if len(cmd) <= 90 else cmd[:87] + "..."
        a = r["amd"][0] + (f' ({r["amd"][1]})' if r["amd"][1] else "")
        d = r["dc"] + (f' ({r["dc_detail"]})' if r["dc_detail"] else "")
        cells = [str(i), cmd, a, r["decision"] or "-", r["axis"], d]
        if md:
            print("| " + " | ".join(c.replace("|", "\\|") if j != 1 else f"`{c}`".replace("|", "\\|")
                                    for j, c in enumerate(cells)) + " |")
        else:
            print(f"  {i:>2} {cmd[:60]:<60} amd={a:<28} {cells[3]:<6} axis={r['axis']:<8} dc={d}")


def main(argv):
    if argv[:1] == ["--latest"]:
        for e in latest(argv[1]):
            print(json.dumps(e, sort_keys=True))
        return 0
    md = "--md" in argv
    expect = None
    if "--expect" in argv:
        expect = json.load(open(argv[argv.index("--expect") + 1]))
    pos = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--expect")]
    table, orphans = rows(ledger_events(pos[0]), latest(pos[1]))
    show(table, md)
    if expect is not None:
        return 0 if check(table, orphans, expect) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
