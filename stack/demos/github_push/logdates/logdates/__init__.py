# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""logdates: dates read out of log lines, and how old they are."""

from .dates import age_label, parse_date

__all__ = ["age_label", "parse_date"]
