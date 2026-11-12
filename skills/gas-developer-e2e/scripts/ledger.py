#!/usr/bin/env python3
"""ledger.py: read a GAS audit.db.

  ledger.py AUDIT_DB [EVENT_PREFIX ...]   one line per event: id, time, event, flattened data
  ledger.py --counts AUDIT_DB             approvals pending/decided/carried, stale, write-capable calls, classes
  ledger.py --pushes AUDIT_DB             publish grants: repo, ref, approval, named approver

Reads a copy if the gateway may still be writing (take one with sqlite3 ".backup" first).
"""
import json
import sqlite3
import sys
import time

# Envelope fields every event carries; left out of the one-line view.
NOISE = {"event", "time", "event_id", "schema_version", "ingest_source", "trace_id", "span_id", "parent_span_id", "resource", "scope"}


def flat(d, pre=""):
    out = []
    if isinstance(d, dict):
        for k, v in d.items():
            out += flat(v, f"{pre}{k}.")
    elif isinstance(d, list):
        out.append(f"{pre[:-1]}={json.dumps(d)[:200]}")
    else:
        out.append(f"{pre[:-1]}={d}")
    return out


def rows(db, prefixes):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    for i, t, ev, data in c.execute("select id, time, event, data from events order by id"):
        if prefixes and not any(ev.startswith(p) for p in prefixes):
            continue
        try:
            d = json.loads(data or "{}")
        except ValueError:
            d = {"raw": data}
        yield i, t, ev, d


def main(argv):
    if argv and argv[0] == "--counts":
        n = {"pending": 0, "decided": 0, "carried": 0, "stale": 0, "write_capable_calls": 0}
        classes = []
        for _, _, ev, d in rows(argv[1], []):
            f = " ".join(flat(d))
            if ev == "axis.approval.pending":
                n["pending"] += 1
            elif ev == "axis.approval.decided":
                n["decided"] += 1
            elif ev == "axis.approval.carried":
                n["carried"] += 1
            if "outcome=stale" in f:
                n["stale"] += 1
            if ev == "axis.toolcall" and "envelope=WriteCapable" in f:
                n["write_capable_calls"] += 1
            if ev == "llm.turn_classified":
                classes.append(f"{d.get('envelope')}/{d.get('category')}")
        print(" ".join(f"{k}={v}" for k, v in n.items()), "classified=[" + ",".join(classes) + "]")
        return
    if argv and argv[0] == "--pushes":
        c = sqlite3.connect(f"file:{argv[1]}?mode=ro", uri=True)
        cols = [r[1] for r in c.execute("pragma table_info(publish_grants)")]
        want = [x for x in ("repo", "ref", "approval", "named_approver") if x in cols]
        for r in c.execute(f"select {', '.join(want)} from publish_grants"):
            print(" ".join(f"{k}={v}" for k, v in zip(want, r)))
        return
    db, prefixes = argv[0], argv[1:]
    for i, t, ev, d in rows(db, prefixes):
        ts = time.strftime("%H:%M:%S", time.gmtime(t or 0)) + f".{int(((t or 0) % 1) * 10)}"
        d = {k: v for k, v in d.items() if k not in NOISE} if isinstance(d, dict) else d
        print(i, ts, ev, " ".join(flat(d)))


if __name__ == "__main__":
    if not sys.argv[1:]:
        sys.exit(__doc__)
    main(sys.argv[1:])
