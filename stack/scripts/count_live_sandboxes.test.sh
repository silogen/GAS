#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Invalid-negative for the leak check: empty/malformed input must *not* become 0.
# Deliberately skip a real list JSON — the parser must fail the job.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY=(python3 "$HERE/count_live_sandboxes.py")

fail() {
  echo "[count_live] FAIL: $*" >&2
  exit 1
}

ok() {
  echo "[count_live] ok: $*"
}

rc=0
out=""
err=""
set +e
out="$(printf '' | "${PY[@]}" 2>/tmp/count-live-err)"
rc=$?
err="$(cat /tmp/count-live-err)"
set -e
[ "$rc" -ne 0 ] || fail "empty stdin rc=0 (would report zero live)"
printf '%s' "$err" | grep -q 'empty sandbox list' || fail "empty stdin message missing: $err"
ok "empty stdin fails (not zero)"

rc=0
set +e
out="$(printf 'no sandbox\n' | "${PY[@]}" 2>/tmp/count-live-err)"
rc=$?
err="$(cat /tmp/count-live-err)"
set -e
[ "$rc" -ne 0 ] || fail "malformed stdin rc=0"
printf '%s' "$err" | grep -q 'unparseable' || fail "malformed-input message missing: $err"
ok "unparseable list fails"

rc=0
set +e
out="$(printf '%s' '{}' | "${PY[@]}" 2>/tmp/count-live-err)"
rc=$?
err="$(cat /tmp/count-live-err)"
set -e
[ "$rc" -ne 0 ] || fail "missing handles rc=0"
ok "missing handles fails"

rc=0
set +e
out="$(printf '%s' '{"handles":null}' | "${PY[@]}" 2>/tmp/count-live-err)"
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "null handles rc=0 (or [] would have been zero)"
ok "handles null fails (not zero)"

got="$("${PY[@]}" <<'EOF'
{"handles":[]}
EOF
)"
[ "$got" = 0 ] || fail "empty handles printed '$got' want 0"
ok "handles [] is the only zero"

got="$("${PY[@]}" <<'EOF'
{"handles":[{"sandbox_id":"sbx-1"}]}
EOF
)"
[ "$got" = 1 ] || fail "one handle printed '$got' want 1"
ok "one live handle counts as 1"

echo "count_live_sandboxes.test.sh: PASS"
