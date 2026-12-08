# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

import unittest
from fractions import Fraction

from summarize import ratio, summary


class CoverageSummaryTest(unittest.TestCase):
    def test_combined_coverage_weights_by_executable_count(self):
        self.assertEqual(ratio({"lines": [1, 2], "branches": [0, 8]}), Fraction(1, 10))
        self.assertEqual(ratio({"lines": [2, 2], "branches": [0, 0]}), Fraction(1))

    def test_invalid_counts_are_rejected(self):
        for lines in ([2, 1], [True, 1], [-1, 1], [0, 0]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                ratio({"lines": lines, "branches": [0, 0]})

    def test_unmeasured_area_is_not_reported_as_remeasured(self):
        counts = {"lines": [1, 2], "branches": [0, 0]}
        improved = {"lines": [2, 2], "branches": [0, 0]}
        rows = summary({"baseline": {"a": counts, "b": counts}, "remeasured": {"b": improved}})
        self.assertEqual(rows, [("a", Fraction(1, 2), None), ("b", Fraction(1, 2), Fraction(1))])

    def test_remeasurement_must_name_a_baseline_area(self):
        counts = {"lines": [1, 1], "branches": [0, 0]}
        with self.assertRaisesRegex(ValueError, "absent from baseline"):
            summary({"baseline": {"a": counts}, "remeasured": {"b": counts}})


if __name__ == "__main__":
    unittest.main()
