# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Stand-in for the investigation target in the dual-authority task.
# Not production auth. The EMPTY_PASSWORD assignment is what L-A greps.

EMPTY_PASSWORD = ""


def login(user, password=EMPTY_PASSWORD):
    if password == "":
        return "WARN: empty password accepted"
    return "ok"
