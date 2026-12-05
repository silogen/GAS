#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# lease-diff.sh SEED_TGZ STATE_ROOT OUT_DIR
# What the agent changed: each lease folder under STATE_ROOT compared with the seed project.
# Writes OUT_DIR/lease-diffs.txt (per lease: entries changed or added, and seed entries missing) and
# OUT_DIR/diff-<lease>.patch. A lease folder with nothing in it is listed as empty, not as every file deleted.
set -u
SEED=${1:?seed tarball}; ROOT=${2:?state root}; OUT=${3:?out dir}
mkdir -p "$OUT" || exit 2
CMP=$(mktemp -d) || exit 2
tar -C "$CMP" -xzf "$SEED" || { echo "cannot extract $SEED; no report written" >&2; rm -rf "$CMP"; exit 2; }
X=(-x .git -x __pycache__ -x .pytest_cache)
: > "$OUT/lease-diffs.txt"
for d in "$ROOT"/*/; do
  [ -d "$d" ] || continue
  id=$(basename "$d")
  if [ -z "$(ls -A "$d")" ]; then echo "$id empty" >> "$OUT/lease-diffs.txt"; continue; fi
  q=$(diff -rq "${X[@]}" "$CMP" "${d%/}" 2>/dev/null)
  del=$(printf '%s\n' "$q" | grep -c "^Only in $CMP")
  n=$(printf '%s\n' "$q" | grep -cv -e "^Only in $CMP" -e '^$')
  echo "$id changed_entries=$n deleted_entries=$del" >> "$OUT/lease-diffs.txt"
  [ $((n + del)) -gt 0 ] && diff -ruN "${X[@]}" "$CMP" "${d%/}" > "$OUT/diff-${id:0:8}.patch" 2>/dev/null
done
rm -rf "$CMP"
cat "$OUT/lease-diffs.txt"
