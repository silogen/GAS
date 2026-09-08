#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""P0/P1 operator query surface: named refuse vs command_error, plus a tree walk.

Usage:
  query_refusals.py <audit.db>
  query_refusals.py <audit.db> --lease LEASE_ID

No SOC console. D2.2 answerability is this filter. Walks the D1 leases table
(parent_lease_id), not a parent field on the toolcall. M1 refuses use
reason=cross_lease_state; D3 drain uses reason=lease_revoked.
"""

from __future__ import annotations

import json
import sqlite3
import sys


def rows(db: sqlite3.Connection, sql: str, params: tuple = ()) -> list[dict]:
    out = []
    for (data,) in db.execute(sql, params):
        out.append(json.loads(data))
    return out


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: query_refusals.py <audit.db> [--lease LEASE_ID]", file=sys.stderr)
        return 2
    path = argv[1]
    lease = None
    if "--lease" in argv:
        lease = argv[argv.index("--lease") + 1]
    db = sqlite3.connect(path)
    refuses = rows(
        db,
        """
        SELECT data FROM events WHERE event='axis.toolcall'
          AND json_extract(data, '$.admission.decision') = 'refuse'
        ORDER BY id
        """,
    )
    errors = rows(
        db,
        """
        SELECT data FROM events WHERE event='axis.toolcall'
          AND json_extract(data, '$.outcome') = 'command_error'
        ORDER BY id
        """,
    )
    print(f"refuse (admission.decision): {len(refuses)}")
    for e in refuses:
        print(
            f"  seq={e.get('command', {}).get('seq')} lease={e.get('lease_id')} "
            f"reason={e.get('admission', {}).get('reason')} "
            f"block_reason={e.get('block_reason')}"
        )
    print(f"command_error (failing pytest / current-AXIS contain): {len(errors)}")
    if lease:
        ids = [
            r[0]
            for r in db.execute(
                """
                WITH RECURSIVE tree(lease_id) AS (
                  SELECT lease_id FROM leases WHERE lease_id = ?
                  UNION ALL
                  SELECT l.lease_id FROM leases l JOIN tree t
                    ON l.parent_lease_id = t.lease_id
                )
                SELECT lease_id FROM tree
                """,
                (lease,),
            )
        ]
        if not ids:
            ids = [lease]
        placeholders = ",".join("?" * len(ids))
        tree = rows(
            db,
            f"""
            SELECT data FROM events WHERE event='axis.toolcall'
              AND json_extract(data, '$.lease_id') IN ({placeholders})
            ORDER BY id
            """,
            tuple(ids),
        )
        print(f"tree {lease}: {len(tree)} toolcall(s)")
        for e in tree:
            print(
                f"  seq={e.get('command', {}).get('seq')} lease={e.get('lease_id')} "
                f"admission={e.get('admission', {}).get('decision')} "
                f"decision={e.get('decision')} outcome={e.get('outcome')}"
            )
    db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
