# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Dates read out of log lines, and how old they are."""

from datetime import date, datetime

# The formats our log producers write today.
FORMATS = (
    "%Y-%m-%d",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%d %b %Y",
)


def parse_date(text):
    """The datetime a log line's date field names."""
    text = text.strip()
    for fmt in FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError(f"unrecognised date: {text!r}")


def age_label(then, today=None):
    """How old an entry dated `then` is, as a person would say it."""
    today = today or date.today()
    if isinstance(then, datetime):
        then = then.date()
    days = (today - then).days
    if days < 0:
        raise ValueError("the entry is dated in the future")
    return f"{days} days ago"
