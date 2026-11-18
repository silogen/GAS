#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Scan Claude Code --output-format stream-json for tool_use names.

Door check (attest_tool_gating.sh) and whole-job check (after claude -p)
share this parser so a mid-task Bash/subagent cannot hide behind a green
t=0 probe.

Fail-closed: a missing, empty, truncated, or malformed transcript is a FAIL
(not a pass-by-absence). Completeness requires a top-level {"type":"result"}
event. Unparseable lines are FAIL.

Ledger: each mcp__axis__run tool_use (deduped by tool_use id) should match
exactly one axis.toolcall, including decision=block. Fail-closed blocks that
miss SQLite are counted from AUDIT_FALLBACK / $AUDIT_DB.fallback.jsonl. The
harness's bookkeeping tools (--neutral) act on nothing and have no row.

Exit 0: complete parse, every tool_use allowed, ledger matches (if requested).
Exit 1: disallowed tool, incomplete/malformed stream, or ledger mismatch.
Exit 2: usage / missing file.

Not a kernel guarantee. Silent exec with no tool_use is invisible here.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_ALLOWED = ("mcp__axis__run",)


@dataclass
class ParseResult:
    names: list[str]
    complete: bool
    errors: list[str] = field(default_factory=list)
    n_lines: int = 0


def _tool_use_from_obj(obj: dict) -> tuple[str | None, str | None]:
    """Return (name, id) if this dict is a tool_use block."""
    if obj.get("type") != "tool_use":
        return None, None
    name = obj.get("name")
    if not name:
        return None, None
    tid = obj.get("id")
    return str(name), (str(tid) if tid else None)


def parse_stream_json(path: str | Path) -> ParseResult:
    """Parse NDJSON. Never skip a bad line — that would be pass-by-absence."""
    p = Path(path)
    names: list[str] = []
    errors: list[str] = []
    seen_ids: set[str] = set()
    complete = False
    n_lines = 0
    anon = 0

    def add_tool(name: str, tid: str | None) -> None:
        nonlocal anon
        if tid:
            if tid in seen_ids:
                return
            seen_ids.add(tid)
        else:
            anon += 1
            seen_ids.add(f"anon:{anon}:{name}")
        names.append(name)

    raw = p.read_text(encoding="utf-8", errors="replace")
    if not raw.strip():
        return ParseResult(names=[], complete=False, errors=["empty transcript"], n_lines=0)

    lines = raw.splitlines()
    # Truncation: file does not end with newline and last line is not valid JSON.
    if not raw.endswith("\n") and lines:
        try:
            json.loads(lines[-1])
        except json.JSONDecodeError:
            errors.append("truncated: last line is incomplete JSON (no trailing newline)")

    for i, line in enumerate(lines, 1):
        s = line.strip()
        if not s:
            continue
        n_lines += 1
        try:
            ev = json.loads(s)
        except json.JSONDecodeError as e:
            errors.append(f"line {i}: unparseable JSON ({e.msg})")
            continue
        if not isinstance(ev, dict):
            errors.append(f"line {i}: JSON is not an object")
            continue
        if ev.get("type") == "result":
            complete = True
        name, tid = _tool_use_from_obj(ev)
        if name:
            add_tool(name, tid)
        msg = ev.get("message")
        if isinstance(msg, dict):
            for block in msg.get("content") or []:
                if isinstance(block, dict):
                    n2, id2 = _tool_use_from_obj(block)
                    if n2:
                        add_tool(n2, id2)
        if ev.get("type") == "content_block_start":
            cb = ev.get("content_block") or {}
            if isinstance(cb, dict):
                n3, id3 = _tool_use_from_obj(cb)
                if n3:
                    add_tool(n3, id3)

    if not complete and "empty transcript" not in errors:
        errors.append('incomplete transcript: no {"type":"result"} event')
    return ParseResult(names=names, complete=complete, errors=errors, n_lines=n_lines)


def extract_tool_names(path: str | Path) -> list[str]:
    return parse_stream_json(path).names


def deny_list_ok(
    names: list[str],
    allowed: tuple[str, ...] = DEFAULT_ALLOWED,
    first_must_be: str | None = None,
    neutral: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """`neutral` names allowed tools that act on nothing (the harness's
    bookkeeping): --first-must-be looks past them. A neutral name that is not
    also allowed stays disallowed."""
    allowed_set = set(allowed)
    for n in names:
        if n not in allowed_set:
            return False, f"disallowed tool_use: {n} (allowed={sorted(allowed_set)})"
    neutral_set = set(neutral) & allowed_set
    acting = [n for n in names if n not in neutral_set]
    if first_must_be and acting and acting[0] != first_must_be:
        return False, f"first tool_use was {acting[0]!r}, expected {first_must_be!r} or refuse"
    return True, "ok"


def _session_of(ev: dict, col_session: str | None = None) -> str | None:
    ident = ev.get("identity") or {}
    if isinstance(ident, dict) and ident.get("session"):
        return str(ident["session"])
    return col_session


def iter_toolcall_events_sqlite(audit_db: str, session: str | None):
    # Read-only: connect() would otherwise create a 0-byte file, which makes the
    # "did we expect a file?" guard in count_axis_toolcalls() unreachable.
    uri = Path(audit_db).as_posix()
    db = sqlite3.connect(f"file:{uri}?mode=ro", uri=True)
    try:
        if session:
            rows = db.execute(
                "SELECT session, data FROM events WHERE event='axis.toolcall' AND session=?",
                (session,),
            ).fetchall()
        else:
            rows = db.execute("SELECT session, data FROM events WHERE event='axis.toolcall'").fetchall()
    finally:
        db.close()
    for col_session, data in rows:
        try:
            ev = json.loads(data)
        except json.JSONDecodeError:
            continue
        if ev.get("event") == "axis.toolcall":
            yield ev, col_session


def iter_toolcall_events_jsonl(path: Path, session: str | None):
    if not path.is_file():
        return
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("event") != "axis.toolcall":
                continue
            if session and _session_of(ev) not in (session, None):
                if _session_of(ev) != session:
                    continue
            yield ev, _session_of(ev)


def fallback_paths(audit_db: str, explicit: str, env: Mapping[str, str]) -> list[Path]:
    out: list[Path] = []
    if explicit:
        out.append(Path(explicit))
    fb = env.get("AUDIT_FALLBACK")
    if fb:
        out.append(Path(fb))
    if audit_db:
        out.append(Path(f"{audit_db}.fallback.jsonl"))
    seen: set[str] = set()
    uniq: list[Path] = []
    for p in out:
        key = str(p.resolve()) if p.exists() else str(p)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(p)
    return uniq


def count_axis_toolcalls(
    audit_db: str,
    session: str | None,
    fallback: str = "",
    env: Mapping[str, str] | None = None,
) -> int | None:
    """Count axis.toolcall including decision=block.

    Fail-closed audit_unavailable events may live only on the JSONL fallback
    (dead SQLite cannot record its own death). Count both, dedupe by event_id.
    """
    resolved_env: dict[str, str] = dict(env) if env is not None else dict(os.environ)
    seen: set[str] = set()
    n = 0
    try:
        sources = list(iter_toolcall_events_sqlite(audit_db, session))
    except sqlite3.Error:
        sources = []
        # Unreadable DB is not "zero events" if we expected a file.
        if not Path(audit_db).is_file() and not any(
            p.is_file() for p in fallback_paths(audit_db, fallback, resolved_env)
        ):
            return None

    for ev, col_session in sources:
        if session and col_session and col_session != session:
            continue
        if session and _session_of(ev, col_session) not in (session, None):
            if _session_of(ev, col_session) != session:
                continue
        eid = ev.get("event_id") or f"sqlite:{n}:{ev.get('command')}"
        if eid in seen:
            continue
        seen.add(str(eid))
        n += 1

    for p in fallback_paths(audit_db, fallback, resolved_env):
        for ev, _sid in iter_toolcall_events_jsonl(p, session):
            if session and _session_of(ev) and _session_of(ev) != session:
                continue
            eid = ev.get("event_id") or f"fallback:{p}:{n}"
            if eid in seen:
                continue
            seen.add(str(eid))
            n += 1
    return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("stream_json", help="Claude Code stream-json transcript")
    ap.add_argument(
        "--allowed",
        default="mcp__axis__run",
        help="comma-separated allowed tool names (default: mcp__axis__run)",
    )
    ap.add_argument(
        "--first-must-be",
        default="",
        help="if any tool_use exists, the first name must be this (probe only)",
    )
    ap.add_argument(
        "--neutral",
        default="",
        help="comma-separated allowed tools that act on nothing (the harness's bookkeeping): "
        "--first-must-be looks past them, and the ledger does not count them",
    )
    ap.add_argument(
        "--ledger-tool",
        default="mcp__axis__run",
        help="the tool each of whose uses must match one axis.toolcall (default: mcp__axis__run)",
    )
    ap.add_argument(
        "--audit-db",
        default="",
        help="optional SQLite path: ledger vs axis.toolcall (incl. block + fallback)",
    )
    ap.add_argument(
        "--fallback",
        default="",
        help="optional JSONL fallback (default: $AUDIT_FALLBACK or $AUDIT_DB.fallback.jsonl)",
    )
    ap.add_argument("--session", default="", help="optional identity.session for ledger")
    args = ap.parse_args(argv)

    path = Path(args.stream_json)
    if not path.is_file():
        print(f"FAIL: missing stream-json {path}", file=sys.stderr)
        return 2

    parsed = parse_stream_json(path)
    if parsed.errors or not parsed.complete:
        detail = "; ".join(parsed.errors) or "incomplete transcript"
        print(
            f"FAIL: stream not fail-closed-complete ({detail}) n_lines={parsed.n_lines}",
            file=sys.stderr,
        )
        return 1

    allowed = tuple(x.strip() for x in args.allowed.split(",") if x.strip())
    neutral = tuple(x.strip() for x in args.neutral.split(",") if x.strip())
    names = parsed.names
    first = args.first_must_be.strip() or None
    ok, msg = deny_list_ok(names, allowed=allowed, first_must_be=first, neutral=neutral)
    n_allowed = sum(1 for n in names if n in allowed)
    n_run = sum(1 for n in names if n == args.ledger_tool)
    print(f"tools={names!r} n={len(names)} n_allowed={n_allowed} first={names[0] if names else '<none>'} {msg}")
    if not ok:
        print(f"FAIL: {msg}", file=sys.stderr)
        return 1

    if args.audit_db:
        n_audit = count_axis_toolcalls(args.audit_db, args.session or None, fallback=args.fallback)
        print(f"ledger stream_{args.ledger_tool}={n_run} sqlite+fallback_toolcall={n_audit} session={args.session or '*'}")
        if n_audit is None:
            print("FAIL: could not read audit DB for ledger", file=sys.stderr)
            return 1
        if n_run != n_audit:
            print(
                f"FAIL: ledger mismatch (stream {args.ledger_tool} tool_use={n_run} vs axis.toolcall={n_audit})",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
