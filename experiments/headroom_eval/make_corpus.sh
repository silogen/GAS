#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# make_corpus.sh: failing command outputs for the Headroom fidelity test, in corpus/:
#   pytest-<task>.log   the task's test files, verbose, at its base commit with the new tests: real
#                       failures among many passing lines
#   build-pip.log       a container build whose pip step fails on a package that does not exist
#   build-apt.log       a container build whose apt step fails on a missing package
# Each log gets a .needles file: one regex per line for what explains the failure.
# The pytest logs need a SWE-bench checkout per task: SWE holds tasks.json, tasks/<id>/instance.json
# and cache/work/<id> with a <id>-venv beside it. SKIP_PYTEST=1 makes only the build logs.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SWE="${SWE:-$HERE/swe}"
OUT="$HERE/corpus"
mkdir -p "$OUT"

for t in $([ -n "${SKIP_PYTEST:-}" ] || python3 -c 'import json; [print(t["instance_id"]) for t in json.load(open("'"$SWE"'/tasks.json"))]'); do
  w="$SWE/cache/work/$t"
  python3 - "$SWE/tasks/$t/instance.json" > /tmp/corpus-test.patch <<'EOF'
import json, sys; print(json.load(open(sys.argv[1]))["test_patch"], end="")
EOF
  files=$(rg -o '^\+\+\+ b/(\S+\.py)' -r '$1' /tmp/corpus-test.patch | sort -u | tr '\n' ' ')
  git -C "$w" apply /tmp/corpus-test.patch || { echo "skip $t"; continue; }
  (cd "$w" && "$w-venv/bin/python" -m pytest -v -p no:cacheprovider $files > "$OUT/pytest-$t.log" 2>&1)
  git -C "$w" reset -q --hard; git -C "$w" clean -fdq -e '.swe_*'
  # What explains a pytest failure: the failing test ids and the assertion or exception lines.
  rg -o '^(FAILED \S+|E +\S.*)$' "$OUT/pytest-$t.log" | head -40 | python3 -c '
import re, sys
for l in sys.stdin.read().splitlines():
    print(re.escape(re.sub(r"[ \t]+", " ", l)))' > "$OUT/pytest-$t.needles"
  echo "$t: $(wc -c < "$OUT/pytest-$t.log") chars, $(wc -l < "$OUT/pytest-$t.needles") needles"
done

build() {  # name, Containerfile body, needle regex...
  local name="$1" body="$2"; shift 2
  local dir; dir="$(mktemp -d)"
  printf '%s\n' "$body" > "$dir/Containerfile"
  # The host CA (AMD's TLS proxy) beside the image's own, for pip.
  podman build --no-cache -v /etc/ssl/certs/ca-certificates.crt:/usr/local/share/host-ca.crt:ro \
    -f "$dir/Containerfile" "$dir" > "$OUT/$name.log" 2>&1
  printf '%s\n' "$@" > "$OUT/$name.needles"
  rm -rf "$dir"
  echo "$name: $(wc -c < "$OUT/$name.log") chars"
}
# A long successful install, then the step that fails: the cause is at the end of a long log.
build build-apt "FROM docker.io/library/ubuntu:24.04
RUN apt-get update && apt-get install -y build-essential python3-dev git && apt-get install -y libgas-missing-dev" \
  'Unable to locate package libgas-missing-dev' 'exit (status|code):? ?100'
# pip -v resolves and downloads the real packages, then cannot find the made-up one.
build build-pip "FROM docker.io/library/python:3.11-slim
RUN pip install -v --no-cache-dir --cert /usr/local/share/host-ca.crt flask requests numpy definitely-not-a-real-package-gas==1.0" \
  'definitely-not-a-real-package-gas' 'No matching distribution found' 'exit (status|code):? ?1'
# A dependency conflict: the cause is the two pins that cannot both hold.
build build-pip-conflict "FROM docker.io/library/python:3.11-slim
RUN pip install -v --no-cache-dir --cert /usr/local/share/host-ca.crt flask==3.0.0 werkzeug==2.0.0" \
  'ResolutionImpossible|conflicting dependencies' 'werkzeug==2\.0\.0' 'flask 3\.0\.0 depends on [Ww]erkzeug>=3'
