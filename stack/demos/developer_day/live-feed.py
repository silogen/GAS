#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# live-feed.py: the guard board's story while the developer works by hand
# (halo-demo.sh LIVE=1, stage 3). Each second it appends to stages.jsonl, as
# halo-demo.sh's story() does, each new message the developer typed (from
# Claude Code's own conversation file) and what the ledger recorded about it:
# the turn's class, calls refused, installs, holds, decisions, the push, the
# stop. Read only, both sources; it stops when killed.
#
#   live-feed.py AUDIT_DB SINCE_ID STAGES_JSONL 'CLAUDE_CONFIG_DIR/projects/*/*.jsonl'

import glob
import json
import re
import sqlite3
import sys
import time

db_path, since, stages, conv_glob = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
PUSH_RX = re.compile(r"(^|[;&|]\s*)git\s+push\b")
EXPORT_RX = re.compile(r"(^|\s)export\s")


def story(**kv):
    with open(stages, "a") as f:
        f.write(json.dumps({**{k: str(v) for k, v in kv.items()}, "t": time.time()}) + "\n")


def result(ok, text):
    story(kind="result", ok=ok, text=text)


def typed(entry):
    """The text the developer typed, for a user entry that is not a tool result or a command."""
    if entry.get("type") != "user" or entry.get("isMeta"):
        return None
    content = (entry.get("message") or {}).get("content")
    if isinstance(content, list):
        if any(isinstance(c, dict) and c.get("type") == "tool_result" for c in content):
            return None
        content = " ".join(c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text")
    if not isinstance(content, str):
        return None
    text = content.strip()
    return text if text and not text.startswith("<") else None


def conversations():
    """Each conversation file's lines: a resume may continue the file or start another."""
    out = {}
    for path in glob.glob(conv_glob):
        try:
            with open(path) as f:
                out[path] = f.readlines()
        except OSError:
            pass
    return out


def cmd_of(e):
    argv = (e.get("command") or {}).get("argv_redacted")
    text = " ".join(argv) if isinstance(argv, list) else str(argv or "")
    return re.sub(r"^bash -c ", "", text)


def said(event, e):
    if event == "llm.turn_classified":
        row = f" ({e['category']})" if e.get("category") else ""
        return "note", f"GAS classified the message {e.get('envelope') or '?'}{row}: its lease is that size"
    if event == "axis.toolcall":
        cmd = cmd_of(e)
        if e.get("decision") == "block":
            return "0", f"GAS refused {cmd[:90]} ({e.get('block_reason') or 'refused'})"
        if PUSH_RX.search(cmd):
            return "1", "the push went out: the exported files, to the catalog's branch"
        if EXPORT_RX.search(cmd):
            return "1", f"exported: {cmd[:90]}"
        return None
    if event == "axis.registry_call":
        g = e.get("registry") or {}
        if g.get("stage") != "done":
            return None
        if g.get("decision") == "installed":
            got = ", ".join(f"{p.get('name')}=={p.get('version')}" for p in (g.get("installed") or g.get("delivered") or []))
            return "1", f"installed through the registry hop: {got or 'the lockfile'}"
        return "0", f"install refused ({g.get('reason') or g.get('decision')}{', ' + g['scope'] + ' only' if g.get('scope') else ''})"
    if event == "axis.approval.pending":
        a = e.get("approval") or {}
        return "note", f"held for the approver: turn {a.get('turn', '?')} asks for {a.get('envelope') or a.get('category') or 'more'}"
    if event == "axis.approval.decided":
        a = e.get("approval") or {}
        why = f": {a['reason']}" if a.get("reason") else ""
        return ("1" if a.get("decision") == "approved" else "0"), f"the approver {a.get('decision') or '?'} it, as {a.get('approver') or '?'}{why}"
    if event == "axis.taint":
        t = e.get("taint") or {}
        if t.get("cleared") or e.get("cleared"):
            return "1", "the approver cleared the taint, with a reason on record"
        return None
    if event == "axis.approval.stop":
        a = e.get("approval") or e
        return "0", f"the approver stopped the work: {len(a.get('revoked') or [])} lease(s) revoked"
    return None


EVENTS = ("llm.turn_classified", "axis.toolcall", "axis.registry_call", "axis.approval.pending",
          "axis.approval.decided", "axis.taint", "axis.approval.stop")
seen = {path: len(lines) for path, lines in conversations().items()}
last_id = since
while True:
    for path, lines in conversations().items():
        for line in lines[seen.get(path, 0):]:
            try:
                text = typed(json.loads(line))
            except ValueError:
                text = None
            if text:
                story(kind="ask", label="the developer", prompt=text)
        seen[path] = max(seen.get(path, 0), len(lines))
    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2) as db:
            rows = db.execute(
                f"SELECT id, event, data FROM events WHERE id > ? AND event IN ({','.join('?' * len(EVENTS))}) ORDER BY id",
                (last_id, *EVENTS)).fetchall()
    except sqlite3.Error:
        rows = []
    for i, event, data in rows:
        last_id = max(last_id, i)
        try:
            out = said(event, json.loads(data))
        except ValueError:
            out = None
        if out:
            result(*out)
    time.sleep(1)
