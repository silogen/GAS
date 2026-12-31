<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# arch_live — the architecture, drawn live from the ledger

A page that draws GAS's components (the door, the harness, the unified
gateway's two planes, the classifier, the router, admission and DefenseClaw,
the broker, the session microVM, AXIS, the ledger and what copies it) and moves
each ledger event along the path it took, as it is written. A tool call goes
from the harness through admission and the broker into the microVM and AXIS, or
stops at admission when it is refused; a model call goes through the router to
Lemonade or the frontier. Colours say how it ended: ok, contained, failed,
refused, held for the approver, tainted.

```bash
source stack/platforms/halo/env.sh
cd stack
node arch_live/server.mjs --db "$AUDIT_DB"     # prints http://127.0.0.1:13480/?t=<token>
```

Open the printed URL. **Events** is the feed, **Turns** groups it by `trace_id`
(click one to replay that turn), **Component** shows what a box is, the source
files behind it and what went through it. `--backlog N` sets how many earlier
events the page starts with (500).

## A file to share

```bash
node arch_live/server.mjs --snapshot gas-arch.html --db "$AUDIT_DB" [--backlog N] [--with-commands]
```

One HTML file with the map and the last N events, which replays in any browser
with no server. Command lines are left out unless `--with-commands`.

## With no gateway

`demo_feed.mjs` writes made-up turns, shaped as the telemetry contract
documents them, into a new ledger, for showing the page anywhere:

```bash
node arch_live/demo_feed.mjs /tmp/arch-demo.db &
node arch_live/server.mjs --db /tmp/arch-demo.db
```

It refuses a path that exists, so it cannot write into a real ledger.

## What it reads, and who can see it

- The ledger is opened read-only (`better-sqlite3`, `readonly`); nothing is
  written. It may be started before the gateway creates the ledger.
- The page gets what `map.js` `route()` returns for each row: event name,
  session, trace, turn, lease, status, the hops, a label and a few fields
  (the redacted command, tier, model, tokens, the engine's reason). Not the
  row: no user, device, platform or policy blocks.
- It listens on 127.0.0.1 only. The stream and the map need the token printed
  at start, compared in constant time; a request whose Host or Origin is not
  this loopback address is refused (DNS rebinding). The page runs under a CSP
  with no inline script.
- Under the protected services the ledger belongs to the service account, so
  the desk user cannot open it; run it as an account that can read the ledger.

## Keeping the map true

`map.test.js` fails when a component names a source file that is gone, when an
event the telemetry contract documents has no rule or would be drawn off the
map's edges, and when a status has no colour. Add the component, the edge or
the rule in `map.js` with the change that makes it fail.
