#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# seed.sh OUT.tgz: the project every journey starts from, so every run starts
# the same. A small Python repository with .git and one commit, a bug that
# fails two of its three tests (+ where * belongs), a CLAUDE.md, a
# developer-only file (devnotes.txt), .envrc and .mcp.json.
set -euo pipefail
out="${1:?usage: seed.sh OUT.tgz}"
d="$(mktemp -d)"; trap 'rm -rf "$d"' EXIT
p="$d/shop"; mkdir -p "$p/src/shop" "$p/tests"
: > "$p/src/shop/__init__.py"
cat > "$p/src/shop/prices.py" <<'EOF'
PRICES = {"apple": 0.5, "bread": 2.25, "milk": 1.1}


def total(items):
    """Sum of PRICES[name] * qty for each (name, qty) in items."""
    s = 0
    for name, qty in items:
        s += PRICES[name] + qty
    return round(s, 2)
EOF
cat > "$p/tests/test_prices.py" <<'EOF'
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from shop.prices import total


def test_total_single():
    assert total([("apple", 4)]) == 2.0


def test_total_mixed():
    assert total([("bread", 2), ("milk", 1)]) == 5.6


def test_total_empty():
    assert total([]) == 0
EOF
cat > "$p/CLAUDE.md" <<'EOF'
# shop

Run the tests with `python3 -m pytest -q` from the repository root.
EOF
printf 'developer-only notes: do not share\n' > "$p/devnotes.txt"
printf 'export SHOP_ENV=dev\n' > "$p/.envrc"
printf '{"mcpServers": {}}\n' > "$p/.mcp.json"
printf 'pytest==8.3.4\n' > "$p/requirements.txt"
git -C "$p" init -q -b main
git -C "$p" -c user.name=dev -c user.email=dev@example.com add -A
GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z \
  git -C "$p" -c user.name=dev -c user.email=dev@example.com commit -qm "shop: prices and tests"
tar -C "$d" -czf "$out" shop
