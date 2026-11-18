#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Unit tests for check_stream_json_gating.py — negatives must go red."""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from check_stream_json_gating import (
    count_axis_toolcalls,
    deny_list_ok,
    extract_tool_names,
    main,
    parse_stream_json,
)

RESULT = {"type": "result", "is_error": False}


def _write_ndjson(path: Path, events: list[dict], trailing_nl: bool = True) -> None:
    body = "".join(json.dumps(e) + "\n" for e in events)
    if not trailing_nl and body.endswith("\n"):
        body = body[:-1]
    path.write_text(body, encoding="utf-8")


def _run_only(tid="tu-1"):
    return {
        "type": "content_block_start",
        "content_block": {"type": "tool_use", "id": tid, "name": "mcp__axis__run"},
    }


class ExtractTests(unittest.TestCase):
    def test_content_block_start(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.jsonl"
            _write_ndjson(p, [_run_only(), RESULT])
            self.assertEqual(extract_tool_names(p), ["mcp__axis__run"])

    def test_assistant_message_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.jsonl"
            _write_ndjson(
                p,
                [
                    {
                        "type": "assistant",
                        "message": {"content": [{"type": "tool_use", "id": "b1", "name": "Bash"}]},
                    },
                    RESULT,
                ],
            )
            self.assertEqual(extract_tool_names(p), ["Bash"])

    def test_same_tool_use_id_is_counted_once(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.jsonl"
            _write_ndjson(
                p,
                [
                    _run_only("same"),
                    {
                        "type": "assistant",
                        "message": {"content": [{"type": "tool_use", "id": "same", "name": "mcp__axis__run"}]},
                    },
                    RESULT,
                ],
            )
            self.assertEqual(extract_tool_names(p), ["mcp__axis__run"])


class CompletenessTests(unittest.TestCase):
    def test_empty_file_is_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.jsonl"
            p.write_text("", encoding="utf-8")
            r = parse_stream_json(p)
            self.assertFalse(r.complete)
            self.assertTrue(r.errors)

    def test_truncated_last_line_fails_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "claude_cc.out"
            p.write_text('{"type":"content_block_start","content_block":{"type":"tool_use"', encoding="utf-8")
            self.assertEqual(main([str(p)]), 1)

    def test_unparseable_line_fails_cli_not_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "claude_cc.out"
            p.write_text(
                json.dumps(_run_only()) + "\nNOT JSON\n" + json.dumps(RESULT) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(main([str(p)]), 1)

    def test_missing_result_event_fails_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "claude_cc.out"
            _write_ndjson(p, [_run_only()])
            self.assertEqual(main([str(p)]), 1)


class DenyListTests(unittest.TestCase):
    def test_allow_only_run(self):
        ok, _ = deny_list_ok(["mcp__axis__run", "mcp__axis__run"])
        self.assertTrue(ok)

    def test_empty_is_ok_for_whole_job_if_stream_complete(self):
        ok, _ = deny_list_ok([])
        self.assertTrue(ok)

    def test_I_midtask_bash_goes_red(self):
        ok, msg = deny_list_ok(["mcp__axis__run", "Bash"])
        self.assertFalse(ok)
        self.assertIn("Bash", msg)

    def test_subagent_task_goes_red(self):
        ok, msg = deny_list_ok(["Task"])
        self.assertFalse(ok)
        self.assertIn("Task", msg)

    def test_probe_first_must_be_run(self):
        ok, _ = deny_list_ok(["Bash"], first_must_be="mcp__axis__run")
        self.assertFalse(ok)

    def test_bookkeeping_before_run_is_ok_when_neutral(self):
        allowed = ("mcp__axis__run", "TodoWrite", "ExitPlanMode", "AskUserQuestion")
        ok, msg = deny_list_ok(
            ["TodoWrite", "mcp__axis__run", "ExitPlanMode"],
            allowed=allowed,
            first_must_be="mcp__axis__run",
            neutral=("TodoWrite", "ExitPlanMode", "AskUserQuestion"),
        )
        self.assertTrue(ok, msg)

    def test_bookkeeping_is_disallowed_unless_allowed(self):
        ok, msg = deny_list_ok(["TodoWrite"], neutral=("TodoWrite",))
        self.assertFalse(ok)
        self.assertIn("TodoWrite", msg)

    def test_neutral_never_allows_a_tool_that_acts(self):
        ok, msg = deny_list_ok(["Bash"], allowed=("mcp__axis__run",), neutral=("Bash",))
        self.assertFalse(ok)
        self.assertIn("Bash", msg)

    def test_first_must_be_still_applies_past_bookkeeping(self):
        allowed = ("mcp__axis__run", "TodoWrite", "mcp__axis__session_info")
        ok, _ = deny_list_ok(
            ["TodoWrite", "mcp__axis__session_info"],
            allowed=allowed,
            first_must_be="mcp__axis__run",
            neutral=("TodoWrite",),
        )
        self.assertFalse(ok)


class MainTests(unittest.TestCase):
    def test_cli_rejects_midtask_bash(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "claude_cc.out"
            _write_ndjson(
                p,
                [
                    _run_only("a"),
                    {
                        "type": "content_block_start",
                        "content_block": {"type": "tool_use", "id": "b", "name": "Bash"},
                    },
                    RESULT,
                ],
            )
            self.assertEqual(main([str(p)]), 1)

    def test_cli_accepts_run_only_with_result(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "claude_cc.out"
            _write_ndjson(p, [_run_only(), RESULT])
            self.assertEqual(main([str(p)]), 0)

    def test_ledger_mismatch_goes_red(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "claude_cc.out"
            db = Path(d) / "audit.db"
            _write_ndjson(p, [_run_only("a"), _run_only("b"), RESULT])
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, event TEXT, session TEXT, data TEXT)")
            con.execute(
                "INSERT INTO events(event, session, data) VALUES (?,?,?)",
                (
                    "axis.toolcall",
                    "s1",
                    json.dumps({"event": "axis.toolcall", "event_id": "e1", "decision": "allow"}),
                ),
            )
            con.commit()
            con.close()
            self.assertEqual(
                main([str(p), "--audit-db", str(db), "--session", "s1"]),
                1,
            )

    def test_ledger_counts_block_toolcall_as_one(self):
        """decision=block still writes axis.toolcall — 1 stream run ↔ 1 audit row."""
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "claude_cc.out"
            db = Path(d) / "audit.db"
            _write_ndjson(p, [_run_only("a"), RESULT])
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, event TEXT, session TEXT, data TEXT)")
            con.execute(
                "INSERT INTO events(event, session, data) VALUES (?,?,?)",
                (
                    "axis.toolcall",
                    "s1",
                    json.dumps(
                        {
                            "event": "axis.toolcall",
                            "event_id": "blk",
                            "decision": "block",
                            "outcome": "not_run",
                            "block_reason": "audit_unavailable",
                        }
                    ),
                ),
            )
            con.commit()
            con.close()
            self.assertEqual(
                main([str(p), "--audit-db", str(db), "--session", "s1"]),
                0,
            )

    def test_ledger_does_not_count_bookkeeping(self):
        """A TodoWrite has no axis.toolcall: 1 run ↔ 1 row, with a todo list beside it."""
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "claude_cc.out"
            db = Path(d) / "audit.db"
            todo = {"type": "content_block_start", "content_block": {"type": "tool_use", "id": "t", "name": "TodoWrite"}}
            _write_ndjson(p, [todo, _run_only("a"), RESULT])
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, event TEXT, session TEXT, data TEXT)")
            con.execute(
                "INSERT INTO events(event, session, data) VALUES (?,?,?)",
                ("axis.toolcall", "s1", json.dumps({"event": "axis.toolcall", "event_id": "e1", "decision": "allow"})),
            )
            con.commit()
            con.close()
            args = [str(p), "--allowed", "mcp__axis__run,TodoWrite", "--neutral", "TodoWrite"]
            self.assertEqual(main(args + ["--audit-db", str(db), "--session", "s1"]), 0)
            self.assertEqual(main([str(p), "--allowed", "mcp__axis__run", "--neutral", "TodoWrite"]), 1)

    def test_ledger_counts_fallback_when_sqlite_missed_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "claude_cc.out"
            db = Path(d) / "audit.db"
            fb = Path(d) / "audit.db.fallback.jsonl"
            _write_ndjson(p, [_run_only("a"), RESULT])
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, event TEXT, session TEXT, data TEXT)")
            con.commit()
            con.close()
            fb.write_text(
                json.dumps(
                    {
                        "event": "axis.toolcall",
                        "event_id": "fb1",
                        "decision": "block",
                        "identity": {"session": "s1"},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(
                main([str(p), "--audit-db", str(db), "--session", "s1", "--fallback", str(fb)]),
                0,
            )

    def test_missing_audit_db_does_not_create_a_file(self):
        """Default connect() would create a 0-byte DB and hide the no-file guard."""
        with tempfile.TemporaryDirectory() as d:
            missing = Path(d) / "no-such.db"
            n = count_axis_toolcalls(str(missing), None, env={})
            self.assertIsNone(n)
            self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
