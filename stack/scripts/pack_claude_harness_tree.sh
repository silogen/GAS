#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Pack host `claude` + `node` into a directory mkfs.ext4 -d can use as /harness.
# Guest rootfs does not ship Node or Claude. Do not use the global npm prefix
# when `claude` is an nvm shim — that prefix is often a different Node.
#
# ≥2.1.113: package.json bin is bin/claude.exe (native ELF after postinstall,
# no cli.js). Copy that ELF to bin/claude. Do not exec it with node.
# ≤2.1.112: cli.js — wrap with /harness/bin/node.
#
#   CLAUDE_HARNESS_TREE=$(bash scripts/pack_claude_harness_tree.sh)
#   CLAUDE_HARNESS_TREE=/path bash scripts/halo_claude_harness_vm_e2e.sh
#
# Prints the tree path on stdout. The tree must contain bin/claude and bin/node.

set -euo pipefail

OUT="${1:-}"
if [ -z "$OUT" ]; then
  OUT="$(mktemp -d "${TMPDIR:-/tmp}/claude-harness.XXXXXX")"
else
  mkdir -p "$OUT"
fi
mkdir -p "$OUT/bin" "$OUT/lib/node_modules/@anthropic-ai"

CLAUDE_BIN="${CLAUDE_BIN:-$(command -v claude 2>/dev/null || true)}"
if [ -z "$CLAUDE_BIN" ] || [ ! -x "$CLAUDE_BIN" ]; then
  echo "FAIL: claude not on PATH (set CLAUDE_BIN)" >&2
  exit 2
fi
# Same Node that runs this claude (nvm), not /usr/bin/node.
NODE_BIN="${NODE_BIN:-$(dirname "$CLAUDE_BIN")/node}"
if [ ! -x "$NODE_BIN" ]; then
  NODE_BIN="$(command -v node 2>/dev/null || true)"
fi
if [ -z "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; then
  echo "FAIL: node not next to claude (set NODE_BIN); guest rootfs has no node" >&2
  exit 2
fi

NODE_REAL="$(readlink -f "$NODE_BIN")"
cp -a "$NODE_REAL" "$OUT/bin/node"
chmod 0755 "$OUT/bin/node"

find_pkg() {
  local dir real prefix
  real="$(readlink -f "$CLAUDE_BIN")"
  dir="$(dirname "$real")"
  while [ "$dir" != / ] && [ -n "$dir" ]; do
    if [ -f "$dir/package.json" ]; then
      if python3 -c "import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get('name')=='@anthropic-ai/claude-code' else 1)" "$dir/package.json"; then
        printf '%s\n' "$dir"
        return 0
      fi
    fi
    dir="$(dirname "$dir")"
  done
  prefix="$(cd "$(dirname "$CLAUDE_BIN")/.." && pwd)"
  if [ -d "$prefix/lib/node_modules/@anthropic-ai/claude-code" ]; then
    printf '%s\n' "$prefix/lib/node_modules/@anthropic-ai/claude-code"
    return 0
  fi
  return 1
}

PKG="$(find_pkg || true)"
if [ -z "$PKG" ] || [ ! -d "$PKG" ]; then
  echo "FAIL: cannot find @anthropic-ai/claude-code next to $CLAUDE_BIN ($(readlink -f "$CLAUDE_BIN"))" >&2
  exit 2
fi
echo "package=$PKG" >&2

KIND="$(python3 - "$PKG" "$OUT" <<'PY'
import json, os, shutil, sys

pkg, out = sys.argv[1], sys.argv[2]
packed = os.path.join(out, "lib", "node_modules", "@anthropic-ai", "claude-code")
if os.path.exists(packed):
    shutil.rmtree(packed)

def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False

def big_elf(path):
    return os.path.isfile(path) and is_elf(path) and os.path.getsize(path) > 4096

candidates = [
    os.path.join(pkg, "bin", "claude.exe"),
    os.path.join(pkg, "bin", "claude"),
    os.path.join(os.path.dirname(pkg), "claude-code-linux-x64", "claude"),
]
native = next((c for c in candidates if big_elf(c)), None)
dest_bin = os.path.join(out, "bin", "claude")

if native:
    shutil.copy2(native, dest_bin)
    os.chmod(dest_bin, 0o755)

    def ignore(dirpath, names):
        skip = []
        for n in names:
            p = os.path.join(dirpath, n)
            if os.path.isfile(p) and os.path.getsize(p) > 8 * 1024 * 1024:
                skip.append(n)
        return skip

    shutil.copytree(pkg, packed, ignore=ignore)
    print(f"native ELF {native} ({os.path.getsize(native)} bytes)", file=sys.stderr)
    print("elf")
    sys.exit(0)

pj_path = os.path.join(pkg, "package.json")
pj = json.load(open(pj_path))
binfield = pj.get("bin")
if isinstance(binfield, str):
    rel = binfield
elif isinstance(binfield, dict):
    rel = binfield.get("claude") or binfield.get("claude-code") or next(iter(binfield.values()), None)
else:
    rel = pj.get("main")
rel = (rel or "").lstrip("./")
entry = os.path.join(pkg, rel) if rel else ""
if not rel or not os.path.isfile(entry):
    for cand in ("cli.js", "dist/cli.js", "cli.mjs", "cli-wrapper.cjs"):
        p = os.path.join(pkg, cand)
        if os.path.isfile(p):
            rel, entry = cand, p
            break
if not rel or not os.path.isfile(entry):
    print("FAIL: packed claude-code has no JS entry and no native ELF", file=sys.stderr)
    print("--- package.json ---", file=sys.stderr)
    print({k: pj.get(k) for k in ("name", "version", "bin", "main")}, file=sys.stderr)
    print("--- top ---", file=sys.stderr)
    for name in sorted(os.listdir(pkg)):
        print(name, file=sys.stderr)
    sys.exit(2)

shutil.copytree(pkg, packed)
wrapper = os.path.join(out, "bin", "claude")
with open(wrapper, "w", newline="\n") as f:
    f.write("#!/bin/sh\n")
    f.write(f"exec /harness/bin/node /harness/lib/node_modules/@anthropic-ai/claude-code/{rel} \"$@\"\n")
os.chmod(wrapper, 0o755)
print(f"js entry {rel}", file=sys.stderr)
print("js")
PY
)"

if [ ! -x "$OUT/bin/claude" ]; then
  echo "FAIL: pack did not write bin/claude" >&2
  exit 2
fi
echo "packed kind=$KIND claude=$CLAUDE_BIN node=$NODE_REAL -> $OUT" >&2
du -sh "$OUT" >&2
# Host smoke: the guest argv is this binary. Native ELF must run without node.
if command -v timeout >/dev/null 2>&1; then
  timeout 30 "$OUT/bin/claude" -v >&2 || timeout 30 "$OUT/bin/claude" --version >&2 || {
    echo "FAIL: packed bin/claude did not print a version" >&2
    exit 2
  }
fi
printf '%s\n' "$OUT"
