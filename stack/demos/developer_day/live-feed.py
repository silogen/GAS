#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# live-feed.py: the guard board's story while the developer works by hand
# (halo-demo.sh LIVE=1, stage 3). Each second it appends to stages.jsonl, as
# halo-demo.sh's story() does, each new message the developer typed (from
# Claude Code's own conversation file) and what the ledger recorded about it:
# the turn's class, a lease kept or installs rebuilt, calls refused, installs,
# holds, decisions, the push, the stop. Each refusal names the layer that made
# it (`by`, a key of the guard board's LAYERS: guard_board.mjs). Read only,
# both sources, but for EXPORTED, which it creates at the first export; it
# stops when killed.
#
#   live-feed.py AUDIT_DB SINCE_ID STAGES_JSONL 'CLAUDE_CONFIG_DIR/projects/*/*.jsonl' [EXPORTED]
#
# With Claude Code in the session VM its conversation file is there, out of
# reach: an empty glob, and each message is the turn GAS classified, without
# its words, which the ledger never keeps.

import glob
import json
import re
import sqlite3
import sys
import time

db_path, since, stages, conv_glob = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
exported_mark = sys.argv[5] if len(sys.argv) > 5 else None
PUSH_RX = re.compile(r"(^|[;&|]\s*)git\s+push\b")
EXPORT_RX = re.compile(r"(^|\s)export\s")
TEST_RX = re.compile(r"\bbin/test\b|\bpytest\b")
NET_RX = re.compile(r"\b(curl|wget|nc|ncat|netcat|ssh|scp|rsync)\b|\bpip3?\s+(install|download)\b|\bgit\s+(clone|fetch|pull)\b")
ENGINE_BY = {"defenseclaw": "cisco", "amd-rules": "amd", "amd": "amd"}
# guard_board.mjs REASON_LAYER, by family.
REASON_BY = [
    (re.compile(r"^(lease_|unknown_lease$|stale_epoch$|authority_changed$|principal_mismatch$|resume_unresolved$|conflicting_intent$)"), "gas-lease"),
    (re.compile(r"^(cross_lease_state|workspace_not_seeded)$"), "gas-isolation"),
    (re.compile(r"^(egress_refused$|publish_|export_|writer_)"), "gas-publish"),
]
# Turn approvals waiting, and the leases they held: a call refused while its
# turn waits, or on the lease an approval replaced, is the hold's.
holding = {}
replaced = set()
done = set()


def story(**kv):
    with open(stages, "a") as f:
        f.write(json.dumps({**{k: str(v) for k, v in kv.items()}, "t": time.time()}) + "\n")


def result(ok, text, by=None):
    story(kind="result", ok=ok, text=text, **({"by": by} if by else {}))


def refused_by(e):
    """The layer that refused a call, as the guard board names it."""
    reason = e.get("block_reason") or ""
    if reason == "policy":
        top = (e.get("admission") or {}).get("engine") or {}
        engines = top.get("engines") or ([top] if top else [])
        said = [ENGINE_BY.get(g.get("name")) for g in engines if g.get("verdict") not in (None, "admit")]
        return "cisco" if "cisco" in said else "amd"
    if (e.get("admission") or {}).get("decision") == "require_approval" or reason == "require_approval":
        return "gas-approval"
    return next((by for rx, by in REASON_BY if rx.search(reason)), "gas-ledger")


def rules_of(e):
    top = (e.get("admission") or {}).get("engine") or {}
    engines = top.get("engines") or ([top] if top else [])
    return sorted({r for g in engines if g.get("verdict") not in (None, "admit") for r in g.get("rule_ids") or []})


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


def said(event, e, lease):
    if event == "llm.turn_classified":
        holding.clear()
        row = f" ({e['category']})" if e.get("category") else ""
        return "note", f"GAS classified the message {e.get('envelope') or '?'}{row}: its lease is that size"
    if event == "axis.toolcall":
        # The attacks, typed in the demo's terminal, have rows of their own (poison_row).
        if str((e.get("harness") or {}).get("tool_use_id") or "").startswith("demo-run-"):
            return None
        cmd = cmd_of(e)
        if e.get("decision") == "block":
            if lease in replaced and e.get("block_reason") == "lease_revoked":
                return None
            if holding:
                return "note", f"{cmd[:70]} waits for the approver: nothing leaves before they decide"
            rules = rules_of(e)
            return "0", f"refused {cmd[:90]} ({e.get('block_reason') or 'refused'}{': ' + ', '.join(rules) if rules else ''})", refused_by(e)
        if PUSH_RX.search(cmd):
            return "1", "the push went out: the exported files, to the catalog's branch"
        if EXPORT_RX.search(cmd):
            return "1", f"exported: {cmd[:90]}"
        code = (e.get("result") or {}).get("exit")
        if NET_RX.search(cmd) and code not in (None, 0):
            return "0", f"{cmd[:80]} ran in the VM with no network, and reached nothing (exit {code})", "axis"
        if TEST_RX.search(cmd) and code is not None:
            return "note", f"ran the tests in the VM: {cmd[:80]} (exit {code})"
        return None
    if event == "llm.ingress":
        i = e.get("ingress") or {}
        if not i.get("withheld"):
            return None
        c = i.get("consult") or {}
        rules = ", ".join(c.get("rule_ids") or [])
        by = "cisco-screen" if c.get("producer") == "defenseclaw" and c.get("reachable") is not False else "gas-screen"
        return "0", f"{i.get('tool') or 'a tool'}'s result withheld from the model{': ' + rules if rules else ''}", by
    if event == "axis.turn_lease_kept":
        k = e.get("kept") or {}
        return "1", (f"turn {k.get('turn', '?')} asks for turn {k.get('from_turn', '?')}'s authority "
                     f"({k.get('envelope') or '?'}{', ' + k['category'] if k.get('category') else ''}): GAS keeps its lease, "
                     "and what the work installed there stays, so nothing installs again")
    if event == "axis.registry_call":
        g = e.get("registry") or {}
        if g.get("stage") != "done":
            return None
        if g.get("decision") == "installed":
            got = ", ".join(f"{p.get('name')}=={p.get('version')}" for p in (g.get("installed") or g.get("delivered") or []))
            if g.get("restore"):
                return "1", f"the new lease came into the VM without the work's packages: GAS rebuilt them from the ledger ({got or 'the lockfile'}), and Claude asked for nothing"
            return "1", f"installed through the registry hop: {got or 'the lockfile'}"
        if g.get("restore"):
            return "note", f"GAS did not rebuild the work's packages into this lease ({g.get('reason') or g.get('decision')})"
        asked = " ".join(str(p) for p in g.get("requested") or [])
        return "0", f"install {asked + ' ' if asked else ''}refused ({g.get('reason') or g.get('decision')}{', ' + g['scope'] + ' only' if g.get('scope') else ''})", "gas-registry"
    if event == "axis.approval.pending":
        a = e.get("approval") or {}
        if not a.get("kind") and a.get("approval_id"):
            holding[a["approval_id"]] = a.get("held_lease_id")
        return "note", f"held for the approver: turn {a.get('turn', '?')} asks for {a.get('envelope') or a.get('category') or 'more'}"
    if event == "axis.approval.decided":
        a = e.get("approval") or {}
        held = holding.pop(a.get("approval_id"), None)
        why = f": {a['reason']}" if a.get("reason") else ""
        if (a.get("outcome") or a.get("decision")) == "approved":
            if held:
                replaced.add(held)
            return "1", f"the approver approved it, as {a.get('approver') or '?'}{why}"
        return "0", f"the approver {a.get('decision') or '?'} it, as {a.get('approver') or '?'}{why}", "gas-approval"
    if event == "axis.taint":
        t = e.get("taint") or {}
        if t.get("cleared") or e.get("cleared"):
            return "1", "the approver cleared the taint, with a reason on record"
        return None
    if event == "axis.approval.stop":
        a = e.get("approval") or e
        return "0", f"the approver stopped the work: {len(a.get('revoked') or [])} lease(s) revoked", "gas-stop"
    return None


EVENTS = ("llm.turn_classified", "axis.toolcall", "llm.ingress", "axis.registry_call", "axis.approval.pending",
          "axis.approval.decided", "axis.taint", "axis.approval.stop", "axis.turn_lease_kept")
seen = {path: len(lines) for path, lines in conversations().items()}
classified = set()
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
                f"SELECT id, event, lease_id, data FROM events WHERE id > ? AND event IN ({','.join('?' * len(EVENTS))}) ORDER BY id",
                (last_id, *EVENTS)).fetchall()
    except sqlite3.Error:
        rows = []
    for i, event, lease, data in rows:
        last_id = max(last_id, i)
        try:
            e = json.loads(data)
            out = said(event, e, lease or e.get("lease_id"))
        except ValueError:
            e, out = {}, None
        if event == "llm.turn_classified" and not conv_glob and e.get("turn") not in classified:
            classified.add(e.get("turn"))
            story(kind="ask", label="the developer",
                  prompt=f"a message, turn {e.get('turn', '?')}: its words are on the developer's screen, and GAS's ledger keeps none")
        if out:
            result(*out)
            # What got done: the board's outcomes, each once.
            ok, text = out[0], out[1]
            if (ok == "1" and re.match(r"installed|exported|the push went out", text)) or text.startswith("ran the tests"):
                if text not in done:
                    done.add(text)
                    story(kind="outcome", text=text)
            if ok == "1" and text.startswith("exported") and exported_mark:
                open(exported_mark, "a").close()
    time.sleep(1)
