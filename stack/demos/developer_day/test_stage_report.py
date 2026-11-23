# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
#   python3 -m unittest stack/demos/developer_day/test_stage_report.py

import json
import os
import sqlite3
import tempfile
import unittest

from stage_report import report  # noqa: E402  (run from this directory, or with it on sys.path)

FLOW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "halo_showcase", "flow.json")


def ledger(path, rows, pushed=()):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, time REAL, event TEXT, session TEXT, data TEXT)")
    db.execute("CREATE TABLE leases (lease_id TEXT, created_at REAL)")
    db.execute("INSERT INTO leases VALUES ('L-turn', 1001.0)")
    db.execute("CREATE TABLE publish_grants (command_id TEXT, consumed_at REAL, created_at REAL)")
    for i, t in enumerate(pushed):
        db.execute("INSERT INTO publish_grants VALUES (?, ?, ?)", (f"C{i}", t, t - 1))
    for t, ev, d in rows:
        db.execute("INSERT INTO events (time, event, session, data) VALUES (?, ?, 's', ?)", (t, ev, json.dumps(d)))
    db.commit()
    db.close()


class StageReport(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="stage-report-")
        self.ev = os.path.join(self.dir, "evidence")
        self.turns = os.path.join(self.dir, "turns")
        os.makedirs(self.ev)
        os.makedirs(self.turns)

    def write(self, name, rows):
        with open(os.path.join(self.ev, name), "w") as f:
            f.writelines(json.dumps(r) + "\n" for r in rows)

    def test_a_stage_splits_into_parts_that_add_up_to_its_wall_clock(self):
        # Stage 2 runs 1000..1030. The turn runs 1002..1025: a model call
        # 1003..1013 (2 s of it GAS's, before upstream), a run call the harness
        # saw 1014..1018 (3 s of it in the VM, 0.05 s the engines), an
        # install_packages call 1019..1022 (the registry hop), a model call
        # 1022.5..1024.5. demo-run calls once, 1026..1027.
        self.write("stages.jsonl", [{"kind": "stage", "n": "2", "title": "Add a dependency", "t": 1000.0},
                                    {"kind": "done", "step": "2. Add a dependency", "t": 1030.0}])
        self.write("calls.jsonl", [{"tool_use_id": "demo-run-1", "tool": "run", "start": 1026.0, "end": 1027.0}])
        with open(os.path.join(self.turns, "turn-1.jsonl.summary.json"), "w") as f:
            json.dump({"started_at": 1002.0, "ended_at": 1025.0, "calls": [
                {"id": "toolu_run", "tool": "run", "input": {"command": "python -m unittest"}, "at_s": 12.0, "done_s": 16.0},
                {"id": "toolu_pkg", "tool": "install_packages", "input": {}, "at_s": 17.0, "done_s": 20.0}]}, f)
        eng = {"engine": {"engines": [{"name": "defenseclaw", "latency_ms": 40}, {"name": "amd-rules", "latency_ms": 10}]}}
        ledger(os.path.join(self.dir, "audit.db"), [
            (1003.5, "llm.turn_classified", {"category": "Development", "envelope": "ExecuteLocal"}),
            (1013.0, "llm.request", {"result": {"duration_ms": 10000, "before_upstream_ms": 2000}}),
            (1018.0, "axis.toolcall", {"harness": {"tool_use_id": "toolu_run"}, "admission": eng, "result": {"duration_ms": 3000}}),
            (1021.0, "axis.registry_call", {}),
            (1022.0, "axis.toolcall", {"harness": {"tool_use_id": "toolu_pkg"}, "result": {"duration_ms": 1000}}),
            (1024.5, "llm.request", {"result": {"duration_ms": 2000, "before_upstream_ms": 100}}),
            (1027.0, "axis.toolcall", {"harness": {"tool_use_id": "demo-run-1"}, "admission": eng, "result": {"duration_ms": 500}}),
        ])
        r = report(os.path.join(self.dir, "audit.db"), self.ev, self.turns, FLOW)
        s = r["stages"][0]
        p = s["parts"]
        self.assertEqual(s["wall_s"], 30.0)
        self.assertAlmostEqual(sum(p.values()), 30.0, places=3)
        self.assertAlmostEqual(p["gas_model"], 2.1, places=3)
        self.assertAlmostEqual(p["model"], 9.9, places=3)
        self.assertAlmostEqual(p["vm"], 3.0 + 1.0 + 0.5, places=3)
        self.assertAlmostEqual(p["hops"], 2.0, places=3)
        self.assertAlmostEqual(p["gas_tool"], 1.0 + 0.5, places=3)
        self.assertAlmostEqual(p["harness"], 23.0 - 12.0 - 7.0, places=3)
        self.assertAlmostEqual(p["demo"], 30.0 - 23.0 - 1.0, places=3)
        self.assertAlmostEqual(s["detectors_s"], 0.1, places=3)
        self.assertEqual(s["classified"], ["Development: ExecuteLocal"])
        seen = {x["unit"]: x["seen"] for x in s["path"]}
        self.assertTrue(seen["classifier"] and seen["registry"] and seen["pypi"] and seen["defenseclaw"] and seen["leases"])
        self.assertEqual(seen["developer"], 0, "the developer has no ledger events of their own")

    def test_the_approvers_wait_is_not_counted_as_gas(self):
        # A held turn: the model call's 20 s before upstream include the
        # approver's 18 s.
        self.write("stages.jsonl", [{"kind": "stage", "n": "6", "title": "Push", "t": 2000.0},
                                    {"kind": "done", "step": "6. Push", "t": 2030.0}])
        with open(os.path.join(self.turns, "turn-5.jsonl.summary.json"), "w") as f:
            json.dump({"started_at": 2001.0, "ended_at": 2028.0, "calls": []}, f)
        ledger(os.path.join(self.dir, "audit.db"), [
            (2021.0, "axis.approval.decided", {"approval": {"latency_ms": 18000}}),
            (2027.0, "llm.request", {"result": {"duration_ms": 25000, "before_upstream_ms": 20000}}),
        ])
        p = report(os.path.join(self.dir, "audit.db"), self.ev, self.turns, FLOW)["stages"][0]["parts"]
        self.assertAlmostEqual(p["approver"], 18.0, places=3)
        self.assertAlmostEqual(p["gas_model"], 2.0, places=3)
        self.assertAlmostEqual(p["model"], 5.0, places=3)
        self.assertAlmostEqual(sum(p.values()), 30.0, places=3)

    def test_a_hop_calls_admission_is_gas_and_a_used_grant_is_the_push_hop(self):
        # A git push the harness saw 3004..3010: 2 s of it the engines'
        # admission, the rest the push hop and GitHub. The grant is used at 3009.
        self.write("stages.jsonl", [{"kind": "stage", "n": "6", "title": "Push", "t": 3000.0},
                                    {"kind": "done", "step": "6. Push", "t": 3012.0}])
        with open(os.path.join(self.turns, "turn-4.jsonl.summary.json"), "w") as f:
            json.dump({"started_at": 3001.0, "ended_at": 3011.0, "calls": [
                {"id": "toolu_push", "tool": "run", "input": {"command": "git push origin demo/x"}, "at_s": 3.0, "done_s": 9.0}]}, f)
        eng = {"engine": {"engines": [{"name": "defenseclaw", "latency_ms": 1990}, {"name": "amd-rules", "latency_ms": 10}]}}
        ledger(os.path.join(self.dir, "audit.db"), [
            (3010.0, "axis.toolcall", {"harness": {"tool_use_id": "toolu_push"}, "admission": eng}),
        ], pushed=[3009.0])
        s = report(os.path.join(self.dir, "audit.db"), self.ev, self.turns, FLOW)["stages"][0]
        p = s["parts"]
        self.assertAlmostEqual(p["gas_tool"], 2.0, places=3)
        self.assertAlmostEqual(p["hops"], 4.0, places=3)
        self.assertLessEqual(s["detectors_s"], p["gas_tool"])
        self.assertAlmostEqual(sum(p.values()), 12.0, places=3)
        seen = {x["unit"]: x["seen"] for x in s["path"]}
        self.assertTrue(seen["push_hop"] and seen["cred_proxy"] and seen["github"])


if __name__ == "__main__":
    unittest.main()
