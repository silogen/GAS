#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Wrap-absent must fail the launch when AXIS_WRAP_REQUIRED is set.
# CVE-shaped fail-open: empty/off wrap silently becoming "no containment."
# Does not need axis or Claude — wrap-absent is decided before either.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WRAP="$HERE/wrap_agent_axis.sh"
# shellcheck source=./tool_gating.env.sh
source "$HERE/tool_gating.env.sh"

fail() {
  echo "[wrap_required] FAIL: $*" >&2
  exit 1
}

ok() {
  echo "[wrap_required] ok: $*"
}

[ -x "$WRAP" ] || [ -f "$WRAP" ] || fail "missing $WRAP"

out=""
rc=0
set +e
out="$(AXIS_WRAP_REQUIRED=1 AXIS_WRAP_AGENT=0 bash "$WRAP" echo should-not-run 2>&1)"
rc=$?
set -e
[ "$rc" -eq 2 ] || fail "wrap-absent rc=$rc want 2"
printf '%s' "$out" | grep -q wrap-absent || fail "wrap-absent message missing: $out"
printf '%s' "$out" | grep -q should-not-run && fail "wrap-absent still ran the command"
ok "wrap_agent_axis.sh wrap-absent"

rc=0
set +e
out="$(AXIS_WRAP_REQUIRED=1 bash "$WRAP" echo should-not-run 2>&1)"
rc=$?
set -e
[ "$rc" -eq 2 ] || fail "unset AXIS_WRAP_AGENT wrap-absent rc=$rc want 2"
ok "wrap-absent with AXIS_WRAP_AGENT unset"

got="$(AXIS_WRAP_REQUIRED=0 AXIS_WRAP_AGENT=0 bash "$WRAP" echo WRAP_PASSTHRU)"
[ "$got" = WRAP_PASSTHRU ] || fail "passthrough got '$got'"
ok "wrap passthrough when not required"

got="$(unset AXIS_WRAP_REQUIRED AXIS_WRAP_AGENT
  bash "$WRAP" echo WRAP_DEFAULT)"
[ "$got" = WRAP_DEFAULT ] || fail "default passthrough got '$got'"
ok "wrap default is off (not WRAP_REQUIRED on Halo e2e)"

rc=0
set +e
AXIS_WRAP_REQUIRED=1 AXIS_WRAP_AGENT=0 axis_wrap_required_gate >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ] || fail "axis_wrap_required_gate rc=$rc want 2"
ok "axis_wrap_required_gate wrap-absent"

AXIS_WRAP_REQUIRED=0 AXIS_WRAP_AGENT=0 axis_wrap_required_gate || fail "gate should pass when wrap is not required"
ok "axis_wrap_required_gate off"

rc=0
set +e
out="$(AXIS_WRAP_AGENT=1 bash "$WRAP" echo should-not-run 2>&1)"
rc=$?
set -e
[ "$rc" -eq 2 ] || fail "wrap without channel rc=$rc want 2"
printf '%s' "$out" | grep -q AXIS_CHANNEL_SOCK || fail "wrap without channel must name AXIS_CHANNEL_SOCK: $out"
printf '%s' "$out" | grep -q should-not-run && fail "wrap without channel still ran the command"
ok "wrap_agent_axis.sh wrap without minted channel"

rc=0
CHAN="$(mktemp -d)"
printf '%s' aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899 >"$CHAN/cookie"
set +e
out="$(AXIS_WRAP_AGENT=1 AXIS_CHANNEL_SOCK="$CHAN/missing.sock" AXIS_CHANNEL_COOKIE_FILE="$CHAN/cookie" AXIS_CHANNEL_PRELOAD="$CHAN/no.so" bash "$WRAP" echo should-not-run 2>&1)"
rc=$?
set -e
[ "$rc" -eq 2 ] || fail "wrap missing preload rc=$rc want 2"
printf '%s' "$out" | grep -q LD_PRELOAD || fail "wrap missing preload message: $out"
rm -rf "$CHAN"
ok "wrap_agent_axis.sh wrap missing libaxis_channel.so"

echo "[wrap_required] PASS"
