#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# e2e-skills.sh — the read-only skills drive in a real Firecracker sandbox:
# the helper packs a pinned skill set, the VM shows it at /skills, a call
# reads and runs it only where its policy grants /skills, nothing in the VM
# writes it, and a set that is not its pin leaves no drive while the helper
# says why (describe, the handle, its log).
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> bash scripts/e2e-skills.sh
#
# The rootfs must come from this tree (guest/build-rootfs.sh): /skills is its
# mount point. The checks run restored from a snapshot template and booted
# cold, since a clone attaches its drives after restore and a cold boot at init.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
ARTIFACTS="${ARTIFACTS:-$ROOT/artifacts}"

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible (add user to the kvm group)" >&2; exit 1; }
for f in firecracker vmlinux rootfs.ext4; do
  [ -f "$ARTIFACTS/$f" ] || { echo "missing $ARTIFACTS/$f" >&2; exit 1; }
done

cargo build --release --manifest-path "$ROOT/Cargo.toml" --bin sandbox-helper >&2
BIN="$(cargo metadata --manifest-path "$ROOT/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"

work="$(mktemp -d "${TMPDIR:-/tmp}/sbx-skills.XXXXXX")"
helper_pid=""
stop_helper() {
  if [ -n "$helper_pid" ]; then
    kill "$helper_pid" 2>/dev/null || true
    wait "$helper_pid" 2>/dev/null || true
  fi
  helper_pid=""
}
trap 'stop_helper; rm -rf "$work"' EXIT

set_dir="$work/set"
mkdir -p "$set_dir/review/scripts"
printf -- '---\nname: review\ndescription: Review a change.\n---\nRun scripts/check.sh with the change.\n' > "$set_dir/review/SKILL.md"
printf '#!/bin/sh\necho "checked $1"\n' > "$set_dir/review/scripts/check.sh"
chmod 0755 "$set_dir/review/scripts/check.sh"
pin="$(node "$HERE/skills_check.mjs" digest "$set_dir")"
echo "skill set $set_dir pinned as $pin"

jail=", \"jail\": {\"bwrap\": \"${BWRAP:-/usr/bin/bwrap}\"}"
if [ "${JAIL:-1}" = 0 ]; then jail=", \"jail\": {\"enabled\": false}"; fi
start_helper() { # NAME DIGEST SNAPSHOT_TEMPLATE: starts the helper, or returns 1 with its log when it exits
  local name="$1" digest="$2" template="$3"
  mkdir -p "$work/$name"
  cat > "$work/$name/helper.json" <<EOF
{
  "control_socket": "$work/$name/helper.sock",
  "state_dir": "$work/$name/state",
  "export_root": "$work/$name/export",
  "require_enforcement": true,
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "workspace_size_mib": 64,
    "skills_source": "$set_dir",
    "skills_digest": "$digest",
    "snapshot_template": $template$jail
  }
}
EOF
  RUST_LOG="${RUST_LOG:-info}" "$BIN/sandbox-helper" --config "$work/$name/helper.json" > "$work/$name/helper.log" 2>&1 &
  helper_pid=$!
  for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do
    [ -S "$work/$name/helper.sock" ] && return 0
    kill -0 "$helper_pid" 2>/dev/null || { wait "$helper_pid" 2>/dev/null || true; helper_pid=""; return 1; }
    sleep 0.1
  done
  echo "helper $name neither listened nor exited within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" >&2
  return 1
}

failed=0
for template in true false; do
  echo "=== snapshot_template=$template"
  if ! start_helper "template-$template" "$pin" "$template"; then
    echo "FAIL helper did not start"; tail -20 "$work/template-$template/helper.log"; failed=1; continue
  fi
  grep -q 'skills image ready' "$work/template-$template/helper.log" && echo "PASS the helper packed the set at start" \
    || { echo "FAIL no 'skills image ready' in the helper log"; failed=1; }
  if ! node "$HERE/skills_check.mjs" check --socket "$work/template-$template/helper.sock" \
       --set "$set_dir" --digest "$pin" --policy "$ROOT/guest/axis-policy.yaml"; then
    failed=1
    find "$work/template-$template/state" -name console.log -exec tail -30 {} \; >&2 || true
  fi
  stop_helper
done

refused_case() { # NAME DIGEST REASON: the helper starts without the drive and says why
  local name="$1" digest="$2" reason="$3"
  if ! start_helper "$name" "$digest" false; then
    echo "FAIL the helper did not start"; tail -5 "$work/$name/helper.log"; failed=1; return
  fi
  if grep -q 'skill set refused' "$work/$name/helper.log" && grep -qF "$reason" "$work/$name/helper.log"; then
    echo "PASS the helper started and logged: $(grep -o 'reason=.*' "$work/$name/helper.log" | head -1)"
  else
    echo "FAIL no 'skill set refused' with the reason in the helper log"; failed=1
  fi
  node "$HERE/skills_check.mjs" refused --socket "$work/$name/helper.sock" --reason "$reason" \
    --policy "$ROOT/guest/axis-policy.yaml" || failed=1
  stop_helper
}

echo "=== a set that does not hash to its pin: no drive, and the helper says why"
wrong="sha256:$(printf '0%.0s' $(seq 1 64))"
refused_case wrong-pin "$wrong" "skills digest mismatch: expected $wrong, found $pin"

echo "=== a link in the set: the same, whatever the pin"
ln -s /etc/passwd "$set_dir/review/passwd"
refused_case link "$pin" "symlink: review/passwd"
rm "$set_dir/review/passwd"

if [ "$failed" = 0 ]; then echo "e2e-skills: every check passed"; else echo "e2e-skills: FAILED" >&2; exit 1; fi
