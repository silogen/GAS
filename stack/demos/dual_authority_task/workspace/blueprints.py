# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Stand-in for the Flask engineering job (empty Blueprint name must fail).
# Mirrors the pallets__flask-5014 class of fix; not a full Flask tree.


class Blueprint:
    def __init__(self, name):
        if not name:
            raise ValueError("Blueprint name may not be empty")
        self.name = name
