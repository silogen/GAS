# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""python3 -m unittest test_swebench, beside swebench.py."""
import json
import os
import unittest

import swebench

HERE = os.path.dirname(os.path.abspath(__file__))
TASK = os.path.join(HERE, "tasks", "sympy__sympy-24539")


class Hunks(unittest.TestCase):
    def test_the_tasks_test_patch_is_one_edit_of_its_test_file(self):
        patch = open(os.path.join(TASK, "test.patch")).read()
        self.assertEqual(swebench.files(patch), ["sympy/polys/tests/test_rings.py"])
        [(f, old, new)] = swebench.hunks(patch)
        self.assertIn('    X, Y, Z = symbols("x,y,z")\n', old)
        self.assertNotIn("U, V, W", old)
        self.assertIn('    assert f.as_expr(U, V, W) == g\n', new)
        self.assertNotIn("f.as_expr(X, Y, Z)", new)
        self.assertTrue(old.startswith("    assert f != g\n") and new.startswith("    assert f != g\n"), "context is kept on both sides")

    def test_two_files_and_no_newline_at_the_end(self):
        patch = ("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n x = 1\n-y = 2\n+y = 3\n"
                 "diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-z = 1\n\\ No newline at end of file\n+z = 2\n\\ No newline at end of file\n")
        self.assertEqual(swebench.hunks(patch), [("a.py", "x = 1\ny = 2\n", "x = 1\ny = 3\n"), ("b.py", "z = 1", "z = 2")])


class Applied(unittest.TestCase):
    patch = ("--- a/t.py\n+++ b/t.py\n@@ -1,2 +1,2 @@\n a = 1\n-b = 1\n+b = 2\n"
             "@@ -5,2 +5,2 @@\n a = 1\n-c = 1\n+c = 2\n")

    def test_hunks_apply_in_order_each_after_the_last(self):
        base = "a = 1\nb = 1\nx\ny\na = 1\nc = 1\n"
        self.assertEqual(swebench.applied(self.patch, "t.py", base), "a = 1\nb = 2\nx\ny\na = 1\nc = 2\n")

    def test_a_hunk_whose_lines_are_gone_does_not_apply(self):
        with self.assertRaisesRegex(ValueError, "hunk 2 of t.py does not apply"):
            swebench.applied(self.patch, "t.py", "a = 1\nb = 1\nc = 1\n")

    def test_a_new_file_is_the_hunks_added_lines(self):
        patch = "--- /dev/null\n+++ b/n.py\n@@ -0,0 +1,2 @@\n+x = 1\n+y = 2\n"
        self.assertEqual(swebench.applied(patch, "n.py", ""), "x = 1\ny = 2\n")


class Score(unittest.TestCase):
    instance = {"instance_id": "t", "FAIL_TO_PASS": ["test_new"], "PASS_TO_PASS": ["test_a", "test_b"]}

    def test_resolved_when_the_new_test_passes_and_the_old_ones_still_do(self):
        log = "sympy/polys/tests/test_rings.py[3] \ntest_a ok\ntest_new ok\ntest_b ok                [OK]\n\n== tests finished: 3 passed =="
        r = swebench.score(self.instance, log)
        self.assertTrue(r["resolved"])
        self.assertEqual((r["fail_to_pass"]["passed"], r["pass_to_pass"]["passed"]), (1, 2))

    def test_a_failing_new_test_or_a_missing_old_one_is_not_resolved(self):
        r = swebench.score(self.instance, "test_a ok\ntest_new F\n")
        self.assertFalse(r["resolved"])
        self.assertEqual(r["fail_to_pass"]["not_passed"], {"test_new": "failed"})
        self.assertEqual(r["pass_to_pass"]["not_passed"], {"test_b": "not run"})

    def test_pytest_lines_count_too(self):
        log = "PASSED t.py::test_a\nPASSED t.py::test_b\nFAILED t.py::test_new - AssertionError"
        self.assertEqual(swebench.score(self.instance, log)["fail_to_pass"]["not_passed"], {"test_new": "failed"})

    def test_the_tasks_instance_names_its_tests(self):
        inst = json.load(open(os.path.join(TASK, "instance.json")))
        self.assertEqual(inst["instance_id"], "sympy__sympy-24539")
        self.assertEqual(inst["FAIL_TO_PASS"], ["test_PolyElement_as_expr"])
        self.assertEqual(len(inst["PASS_TO_PASS"]), 62)


if __name__ == "__main__":
    unittest.main()
