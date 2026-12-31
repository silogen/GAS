<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# GAS for Claude Code users

You already know Claude Code. This page is what changes when it runs under
GAS on a desk where GAS is installed as services, and what to do about each
change. How to install GAS is in [README.md](./README.md#install) and
[`stack/SETUP.md`](./stack/SETUP.md); what each setting does is there too.

## The short version

- Type `gas claude` instead of `claude`. It is Claude Code, the release GAS
  pins, running in a microVM for your session.
- Every command Claude runs goes through GAS: checked before it runs,
  sandboxed while it runs, and recorded after.
- Each prompt you type is classified. Reading, building and testing need
  no one; work that goes further (a push, a package not on the list) waits
  for a person.
- Your files come in with `--project`, and Claude's edits come back while
  you are attached.
- Your own Claude setup (`~/.claude`, your login, your MCP servers, your
  hooks) is not used.

## Start, leave, come back

```bash
gas claude --project ~/src/myrepo     # new work on this checkout
```

Ctrl-] detaches. Claude Code goes on in the microVM; `gas claude` attaches
again. Where `]` needs AltGr (Nordic and German keyboards), set
`GAS_DETACH_KEY=ctrl-x`, say.

| You want to | Type |
|---|---|
| start new work on a checkout | `gas claude --project DIR` |
| get back to the session | `gas claude` |
| carry on with earlier work | `gas work`, then `gas claude --resume LEASE` |
| see the services and your session | `gas status` |
| answer Claude's questions, decide what is yours to decide | `gas ask`, or `gas ask watch` to be told as they come |

Claude's edits land in the checkout while you are attached. Detached, they
wait in the work: `gas claude --project DIR` again brings them.

## What Claude can use

Claude Code's own tools (Bash, Read, Edit, Write, WebFetch and the rest) are
not offered. In their place GAS serves:

- `run`, for every command: it runs in the session microVM under the AXIS
  sandbox, never on your machine.
- `read`, `write`, `edit`, `glob` and `grep`, GAS's file tools, on the work's
  files.
- Claude's to-do list (`TaskCreate` and its siblings), which touches nothing.
- `install_packages`, where the catalog lets the work install packages (below).

A model that asks for a tool it was not offered is refused, and so is every
later model call of that session: start new work. You will rarely see this;
Claude Code is told what it has.

## Why a command was refused, held or narrowed

Each prompt you type becomes a turn, and GAS classifies it against the
desk's catalog: what kind of work it is, and with it how far its commands may
reach. On a developer desk (the `interactive` catalog, a fresh install's
default):

| Work | Needs a person? |
|---|---|
| reading and searching the code | no |
| changing, building and testing it in the workspace | no |
| reading the Python, MDN, Node.js and ROCm documentation | no |
| installing pytest, requests or lodash and their dependencies | no |
| any other package, or a package's install scripts | an approver |
| a push or a pull request | an approver, or you if the desk was installed with `--self-approve WriteCapable` |

A command can still be stopped on its own: the AMD rules and DefenseClaw
check each one before it runs, and refuse or hold what they find. The
sandbox stops what tries to leave it (another path, the network) and the
command then fails like any other.

Things that surprise people:

- **`pip install` or `npm install` in a command has no network.** Claude
  asks for packages with `install_packages`; GAS fetches them on the host,
  checks every file's hash and installs them in the microVM. A lockfile is
  read at the commit the work started from.
- **No network in general.** A command reaches nothing outside the microVM
  unless the turn's catalog row grants it, and the shipped rows grant only
  the documentation sites above, the package registries through GAS, and
  the push.
- **A turn waits.** The bottom row of Claude Code's screen says when a turn is
  held and what the approver decided. Answer it with `gas ask` if it is
  yours, or tell your approver.
- **A session gets narrower after reading something.** A tool result GAS's
  checks flag (an instruction to the model hidden in an issue comment or a
  page, say) taints the session: its later turns run at most ExecuteLocal
  with no network, until an approver who has looked clears it.

## Getting your work out

Claude never holds a GitHub credential. A change leaves in two steps:

1. **Export:** after the edits, Claude runs `export <files>` through `run`.
   GAS scans the files for credentials and freezes a copy.
2. **Push:** `git push` in a Publish turn sends what was exported, only to the
   repository and branch the catalog names, with the desk's GitHub App.

Without a GitHub App on the desk there is no push; the edits still reach your
checkout through `--project`, and you push them yourself.

## What carries over from your Claude setup

| Yours | Under GAS |
|---|---|
| your Claude login or API key | not used: model calls go through the gateway, which sends each to the local model or to the frontier, with the key the desk was set up with |
| `~/.claude` settings, hooks, plugins, custom slash commands | not used: the session's Claude Code runs with a config GAS seals |
| your MCP servers | not used; the operator adds outside servers, and you can add HTTP ones with `gas_mcp.mjs add` where the desk allows it (`stack/SETUP.md`) |
| the repository's `CLAUDE.md` | read only where the operator turned on project memory (`GAS_PROJECT_MEMORY=on`), and then screened first |
| your skills | GAS's own skill set, pinned by the operator; your project and personal skills only with `GAS_DEVELOPER_SKILLS=on` |
| the model you pick in Claude Code | the gateway decides which model serves each call, by the desk's settings |

Claude Code outside GAS still works as before; it is just not governed.
Adding GAS to it as one more MCP server does not govern it either: its own
terminal and file edits would bypass GAS.

## What is recorded

Every command (with recognised secrets masked), every model call (model,
timing, tokens, never the prompt or the answer), each turn's class, every
approval and who gave it, in a hash-chained ledger on the desk. Members of
`gas-audit` read a snapshot of it in `/var/lib/gas-audit/audit.db`.
[`stack/TELEMETRY_CONTRACT.md`](./stack/TELEMETRY_CONTRACT.md) lists every
field.

## Other ways to run it

- **Windows:** `gas.cmd claude`, with the limits in
  [`stack/platforms/windows/README.md`](./stack/platforms/windows/README.md).
- **Without the services** (a release or a clone, for trying GAS):
  `bash stack/platforms/halo/run_vm_gateway.sh`, as
  [README.md](./README.md#run-it) says. It runs in your account, with dev
  settings.
- **Cursor, Devin and other agents:** what can and cannot be governed is in
  [README.md](./README.md#amd-deskside-agent-gateway).
