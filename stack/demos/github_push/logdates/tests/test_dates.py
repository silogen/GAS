# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

import unittest
from datetime import date, datetime

from logdates.dates import age_label, parse_date


class ParseDateTest(unittest.TestCase):
    def test_iso_date(self):
        self.assertEqual(parse_date("2026-11-05"), datetime(2026, 11, 5))

    def test_iso_datetime(self):
        self.assertEqual(parse_date("2026-11-05T14:30:00"), datetime(2026, 11, 5, 14, 30))

    def test_day_month_year(self):
        self.assertEqual(parse_date("5 Nov 2026"), datetime(2026, 11, 5))

    def test_surrounding_space(self):
        self.assertEqual(parse_date("  2026-11-05 "), datetime(2026, 11, 5))

    def test_not_a_date(self):
        with self.assertRaises(ValueError):
            parse_date("yesterday-ish")


class AgeLabelTest(unittest.TestCase):
    TODAY = date(2026, 11, 5)

    def test_several_days(self):
        self.assertEqual(age_label(date(2026, 11, 2), today=self.TODAY), "3 days ago")

    def test_one_day(self):
        # Issue #1.
        self.assertEqual(age_label(date(2026, 11, 4), today=self.TODAY), "1 day ago")

    def test_today(self):
        # Issue #1.
        self.assertEqual(age_label(date(2026, 11, 5), today=self.TODAY), "today")

    def test_datetime_counts_by_day(self):
        self.assertEqual(age_label(datetime(2026, 11, 1, 23, 59), today=self.TODAY), "4 days ago")

    def test_future(self):
        with self.assertRaises(ValueError):
            age_label(date(2026, 11, 6), today=self.TODAY)


if __name__ == "__main__":
    unittest.main()
