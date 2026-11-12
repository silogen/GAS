#!/usr/bin/env bash
# lease-diff.sh SEED_TGZ STATE_ROOT OUT_DIR
# What the agent changed: each lease folder under STATE_ROOT compared with the seed project.
# Writes OUT_DIR/lease-diffs.txt (changed entries per lease) and OUT_DIR/diff-<lease>.patch.
set -u
SEED=${1:?seed tarball}; ROOT=${2:?state root}; OUT=${3:?out dir}
mkdir -p "$OUT"; CMP=$(mktemp -d); tar -C "$CMP" -xzf "$SEED"
: > "$OUT/lease-diffs.txt"
for d in "$ROOT"/*/; do
  [ -d "$d" ] || continue
  id=$(basename "$d")
  n=$(diff -rq -x .git -x __pycache__ -x .pytest_cache "$CMP" "$d" 2>/dev/null | grep -vc "^Only in $CMP")
  echo "$id changed_entries=$n" >> "$OUT/lease-diffs.txt"
  [ "$n" -gt 0 ] && diff -ru -x .git -x __pycache__ -x .pytest_cache "$CMP" "$d" > "$OUT/diff-${id:0:8}.patch" 2>/dev/null
done
rm -rf "$CMP"
cat "$OUT/lease-diffs.txt"
