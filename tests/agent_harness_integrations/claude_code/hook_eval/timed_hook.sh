#!/bin/sh
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# timed_hook.sh TIMINGS NODE HOOK — runs the gateway hook the way Claude Code
# would (payload on stdin), then appends "start end" in epoch milliseconds to
# TIMINGS. measure.sh installs it in place of the bare hook command.
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
start="$(now_ms)"
"$2" "$3"
echo "$start $(now_ms)" >> "$1"
