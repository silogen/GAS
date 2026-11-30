# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash
# shellcheck disable=SC2034  # read by journey.sh and run.sh

# Claude Code, as a journey sees it on its terminal. README.md, "Harnesses",
# lists what every harness file sets.

# Its id in stack/harness/releases.json, whose pinned version build.txt records.
HARNESS_ID=claude-code
HARNESS_NAME="Claude Code"
# On screen once it takes input (grep -E).
HARNESS_READY='for shortcuts'
# On screen while it works (grep, basic): the spinner's interrupt hint, a
# call to the gateway's tools, and the elapsed time after the spinner's word.
HARNESS_BUSY='esc to interrupt\|Calling axis\|… ('
