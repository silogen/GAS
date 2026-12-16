#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Package the ledgers run.sh and defenseclaw.sh kept, one directory per
# scenario, then scan the package for what should not leave the box.
#
#   bash stack/scripts/example_traces/export.sh <run.sh out dir> <package dir> [scenario ...]
#
# With no scenarios, every one in the out dir is packaged under its own name.
# Listed scenarios (e.g. s7 s4 d2) are packaged in that order and numbered:
# s7-router-mix-fallback becomes 1-router-mix-fallback.
#
# The scan fails on the frontier key and warns on this box's $HOME, hostname
# and frontier host. TRACE_SCAN_EXTRA=<regex> adds patterns of your own.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/../.." && pwd)"
OUT="${1:?usage: export.sh <run.sh out dir> <package dir>}"
PKG="${2:?usage: export.sh <run.sh out dir> <package dir>}"
shift 2
out_abs="$(cd "$OUT" && pwd)" || { echo "no out dir $OUT"; exit 1; }
PKG="$(mkdir -p "$PKG" && cd "$PKG" && pwd)" || exit 1
case "$out_abs/" in "$PKG"/*) echo "refusing: $PKG holds the runs in $OUT" >&2; exit 1 ;; esac
[ -z "$(ls -A "$PKG")" ] || [ -f "$PKG/MANIFEST.json" ] || { echo "refusing: $PKG is not empty and not a package" >&2; exit 1; }
rm -rf "$PKG"; mkdir -p "$PKG"

dirs=()
if [ $# -gt 0 ]; then
  for s in "$@"; do
    m=("$OUT/$s"-*/)
    [ -d "${m[0]}" ] || { echo "no $s in $OUT"; exit 1; }
    dirs+=("${m[0]}")
  done
else
  dirs=("$OUT"/[sd][0-9]*/)
fi

: > "$PKG/.names"
n=0
for d in "${dirs[@]}"; do
  name="$(basename "$d")"
  [ -f "$d/ledger.db" ] || { echo "skip $name (no ledger)"; continue; }
  pname="$name"
  if [ $# -gt 0 ]; then n=$((n + 1)); pname="$n-${name#*-}"; fi
  printf '%s %s\n' "$name" "$pname" >> "$PKG/.names"
  p="$PKG/$pname"; mkdir -p "$p/ledger"
  python3 - "$d/ledger.db" "$p" <<'PY'
import json, sqlite3, sys
src, p = sys.argv[1], sys.argv[2]
dst = sqlite3.connect(f"{p}/ledger.db")
sqlite3.connect(src).backup(dst)
dst.execute("pragma journal_mode=DELETE")
dst.row_factory = sqlite3.Row
tables = [r[0] for r in dst.execute(
    "select name from sqlite_master where type='table' and name not like 'sqlite_%' order by name")]
for t in tables:
    with open(f"{p}/ledger/{t}.ndjson", "w") as f:
        for r in dst.execute(f'select * from "{t}" order by rowid'):
            row = dict(r)
            if isinstance(row.get("data"), str):
                try:
                    row["data"] = json.loads(row["data"])
                except ValueError:
                    pass
            f.write(json.dumps(row, sort_keys=True) + "\n")
with open(f"{p}/events.ndjson", "w") as f:
    for (data,) in dst.execute("select data from events order by id"):
        f.write(data + "\n")
dst.close()
PY
  python3 "$STACK/scripts/group_by_trace.py" "$p/events.ndjson" > "$p/by_trace.md"
  node "$HERE/splunk_view.mjs" "$p/ledger.db" "$p/splunk_view.ndjson" >/dev/null || echo "$name: splunk view failed"
  if [ -f "$d/hook.spool.jsonl" ]; then
    python3 "$HERE/dc_join.py" --latest "$d/hook.spool.jsonl" > "$p/hook_events.ndjson"
    [ -f "$d/hook_hec.ndjson" ] && cp "$d/hook_hec.ndjson" "$p/hook_splunk_view.ndjson"
    python3 "$HERE/dc_join.py" "$p/events.ndjson" "$p/hook_events.ndjson" --md > "$p/joined.md"
  fi
  [ -f "$d/run.log" ] && sed "1s/^== $name\$/== $pname/" "$d/run.log" > "$p/run.log"
  [ -f "$HERE/scenarios/$name.md" ] && sed -E "0,/^# [sd][0-9]+ /s//# ${pname%%-*} /" "$HERE/scenarios/$name.md" > "$p/README.md"
  echo "$pname: $(wc -l < "$p/events.ndjson") events$([ -f "$p/hook_events.ndjson" ] && echo ", $(wc -l < "$p/hook_events.ndjson") hook events")"
done
python3 - "$HERE/scenarios/INDEX.md" "$PKG/.names" > "$PKG/README.md" <<'PY'
import re, sys
index, names = sys.argv[1:]
order = [l.split() for l in open(names) if l.strip()]
rows = {}
for line in open(index):
    m = re.match(r"\| `([sd]\d[^`]*)` \|(.*)", line)
    if m:
        rows[m.group(1)] = m.group(2)
done = False
for line in open(index):
    if re.match(r"\| `[sd]\d", line):
        if not done:
            for name, pname in order:
                if name in rows:
                    sys.stdout.write(f"| `{pname}` |{rows[name]}\n")
            done = True
        continue
    sys.stdout.write(line)
PY
rm -f "$PKG/.names"
cp "$STACK/TELEMETRY_CONTRACT.md" "$PKG/"
commit="$(git -C "$STACK" rev-parse --short HEAD 2>/dev/null || echo unknown)"
[ -n "$(git -C "$STACK" status --porcelain 2>/dev/null)" ] && commit="$commit-dirty"
( source "$STACK/platforms/halo/versions.env"
  # The AXIS commit actually built, not the branch name AXIS_REF may hold.
  built="$(cut -d' ' -f2 "${HALO_TOOLS:-$HOME/halo-toolchain}/bin/.axis-ref" 2>/dev/null)" && [ -n "$built" ] && AXIS_REF="$built"
  COMMIT="$commit" python3 - "$PKG" <<'PY'
import datetime, hashlib, json, os, sys
pkg = sys.argv[1]
env = os.environ
scenarios, schema, models = {}, set(), set()
for name in sorted(os.listdir(pkg)):
    ev = os.path.join(pkg, name, "events.ndjson")
    if not os.path.isfile(ev):
        continue
    events = [json.loads(l) for l in open(ev)]
    scenarios[name] = {"events": len(events)}
    hook = os.path.join(pkg, name, "hook_events.ndjson")
    if os.path.isfile(hook):
        scenarios[name]["hook_events"] = sum(1 for l in open(hook) if l.strip())
    for e in events:
        if e.get("schema_version"):
            schema.add(e["schema_version"])
        if e.get("event") == "llm.request":
            a = e.get("attributes") or {}
            models.add((a.get("gen_ai.provider.name"), a.get("gen_ai.response.model") or (e.get("request") or {}).get("model")))
files = {}
for root, _, names in os.walk(pkg):
    for n in sorted(names):
        path = os.path.join(root, n)
        files[os.path.relpath(path, pkg)] = "sha256:" + hashlib.sha256(open(path, "rb").read()).hexdigest()
manifest = {
    "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "commit": env["COMMIT"],
    "schema_version": sorted(schema),
    "versions": {k: env.get(v, "") for k, v in [
        ("node", "NODE_VERSION"), ("claude_code", "CLAUDE_CODE_VERSION"), ("go", "GO_VERSION"),
        ("axis", "AXIS_REF"), ("semantic_router", "ROUTER_REF"), ("defenseclaw", "DEFENSECLAW_REF"),
        ("firecracker", "FC_VERSION")]},
    "models": sorted(f"{p}: {m}" for p, m in models if m),
    "scenarios": scenarios,
    "files": dict(sorted(files.items())),
}
json.dump(manifest, open(os.path.join(pkg, "MANIFEST.json"), "w"), indent=1)
PY
)

echo "== scan"
rc=0
keys=()
for v in "${FRONTIER_AUTH_KEY:-}" "${GATEWAY_KEY:-}" "${ANTHROPIC_API_KEY:-}" "${ANTHROPIC_AUTH_TOKEN:-}"; do
  [ -n "$v" ] && keys+=("$v")
done
[ -n "${ANTHROPIC_CUSTOM_HEADERS:-}" ] && keys+=("${ANTHROPIC_CUSTOM_HEADERS#*: }")
if [ "${#keys[@]}" = 0 ]; then
  echo "WARN: no frontier key in this shell, so the package was not checked for one"
elif grep -rlaF -f <(printf '%s\n' "${keys[@]}") "$PKG"; then
  echo "FAIL: a frontier key is in the files above"; rc=1
fi
warn=("$HOME" "$(hostname)")
host="$(sed -E 's#^[a-z]+://([^/:]+).*#\1#' <<<"${FRONTIER_UPSTREAM:-}")"
[ -n "$host" ] && [ "$host" != api.anthropic.com ] && warn+=("$host")
for w in "${warn[@]}"; do
  [ ${#w} -ge 4 ] || continue
  f="$(grep -rlaF -- "$w" "$PKG" | head -3)"
  [ -n "$f" ] && echo "WARN: '$w' appears in: $(tr '\n' ' ' <<<"$f")"
done
if [ -n "${TRACE_SCAN_EXTRA:-}" ]; then
  f="$(grep -rlaE -- "$TRACE_SCAN_EXTRA" "$PKG" | head -3)"
  [ -n "$f" ] && { echo "FAIL: TRACE_SCAN_EXTRA matches in: $(tr '\n' ' ' <<<"$f")"; rc=1; }
fi
[ $rc = 0 ] && echo "scan done; package in $PKG"
exit $rc
