# Design: DefenseClaw in the AMD GAS stack

**Wrap the agent with its native connector; keep GAS for agents without one**

| | |
|---|---|
| **Status** | Draft for review |
| **Audience** | AMD GAS team, DefenseClaw team |
| **Assumes** | AXIS is fully integrated with DefenseClaw and provides everything this design needs: `defenseclaw sandbox run` starts the agent in an AXIS sandbox, and the admin chooses per group and agent whether AXIS isolates the session, each tool call, or both (section 6) |

## 1. Summary

GAS calls DefenseClaw today as a side scanner: one stateless request per shell command or message, from one
caller, with DefenseClaw running unmanaged. To make that work, GAS also turns off most of the agent: its built-in
tools, its project memory, its settings, skills and plugins. DefenseClaw keeps only its command rules and loses
what answers the gaps the GAS threat model itself lists: who the user is, which agent and sub-agent acted, what
happened earlier in the session, what the user asked for, and what the agent loaded.

This design has two cases:

| The agent... | What runs | DefenseClaw's role | Isolation |
|---|---|---|---|
| **Has a native DefenseClaw connector** (Claude Code, Codex, GitHub Copilot CLI, Cursor, OpenCode, Amp, Devin, Kiro, Hermes, Antigravity and others) | DefenseClaw wraps the agent through the agent's own hooks. The harness stays as it is | The policy engine for the whole session: prompts, every tool call and result, sub-agents, skills, MCP servers, identity and telemetry | AXIS, per session, per tool call, or both, as the admin sets per group and agent |
| **Has no native connector** (a custom harness, a research agent) | The GAS gateway, as built | GAS's admission engine for each prompt and command, made stateful: one session, turn boundaries, results, a verified caller | GAS's: a microVM per session and AXIS per call |

Both cases are one GAS stack. AXIS, the AMD rules, the envelopes, the egress hop, the credential proxy and the
approver are GAS's, and the joint design keeps every one of them. DefenseClaw is the policy coordinator: it decides
with the full session in view and hands each part of the enforcement to the GAS component that does it best
(section 5.3). The design keeps AXIS per call, without disabling the agent.

## 2. Context and problem

GAS governs a coding agent on one deskside machine (Strix Halo). Its GAS gateway sits in both the inference path and
the tool path, and every action runs through one MCP tool, `mcp__axis__run`, in a fresh AXIS sandbox inside a warm
per-session Firecracker microVM. DefenseClaw is the default policy authority for each `run` call.

### Issues with the current GAS design

1. **It disables the harness.** `claude_job.sh` starts Claude Code with its built-in tools off (`--tools ""` or `--bare`), `--setting-sources ""` and `--strict-mcp-config`. The agent loses native Read, Edit, Write and WebFetch, sub-agents, its diff and approval UI, project memory (`CLAUDE.md`), user settings, skills, plugins and the developer's own MCP servers, and is left with one shell tool. Edits become `sed` and heredocs. GAS's own launch-mode table shows `CLAUDE.md` does not reach the model in the mode it uses. A native connector needs none of this: it uses the agent's own hooks and leaves the harness as it is.
2. **DefenseClaw is a side scanner.** Every action reaches DefenseClaw as a synthetic Claude Code `Bash` pre-tool event, under a random `axis-<uuid>` id when the harness has none. Prompts go to a different, generic route as messages, and tool results are screened by GAS without DefenseClaw's rules. DefenseClaw never sees turn boundaries, results joined to their calls, sub-agents, or what the agent loads.
3. **There is no verified user identity.** The user is `AXIS_USER`, an environment variable the launcher sets; GAS's code describes it as "asserted… no auth yet". Nothing ties it to the OS account the agent runs as, and it carries no groups, so policy cannot differ by team or role. DefenseClaw sees one caller for everyone, the GAS gateway (`x-defenseclaw-client: deskside-admission`). On a shared machine two people are indistinguishable, and the audit cannot prove who acted.
4. **Several people on one machine share one policy.** The machine has one GAS gateway, one rule set and an asserted `AXIS_USER`. Several people on one machine either share one policy, or each needs their own GAS stack.
5. **There is no link from the person to the agent.** GAS's identity is a session id (`AXIS_SESSION`, set by the launcher or minted as `cc-<uuid>`) plus user, tenant and device strings. There is no id for the agent install, the chat or the harness. A record cannot answer "which person's which agent, in which chat, made this call", and the same agent cannot be followed from one session to the next. DefenseClaw builds that chain from verified facts: person, agent install (`agt-…`), chat (`ais-…`), sub-agent, tool call.
6. **There is no lifecycle graph in the telemetry.** The GAS ledger is a flat list of events per session, ordered by a sequence number: `llm.session_start`, `llm.request` and `llm.session_end` from one plane, `axis.session_start`, `axis.toolcall` and `axis.session_end` from the other, joined only by a shared session id (GAS documents that a different `LLM_SESSION` silently breaks the join). There are no turn start and stop events, no link from a prompt to the calls it caused or from a result to the call it fed, and no sub-agent, compaction or skill and MCP load events. A SIEM cannot rebuild the chain prompt → call → result → next call → sub-agent, which is what an investigation of a prompt injection needs. DefenseClaw records every lifecycle event from the agent's own hooks, and each record carries the root, parent and child agent and session ids, so a chat and its sub-agents form one tree.
7. **Sub-agents are impossible today, and would be invisible if allowed.** With built-in tools off, Claude Code's sub-agent tool is off too, so the agent cannot delegate. If it were turned back on, every sub-agent's commands would arrive on the same `run` tool under the same session id with no mark of which sub-agent sent them; the turn's envelope would come from the user's prompt, not from the sub-agent's task; and no policy or record could tell the parent from the child. DefenseClaw gets sub-agent start and stop from the agent's hooks and gives each sub-agent its own id under its parent.
8. **It is built for headless jobs.** No network inside the sandbox, every process killed when its call ends, and an approver for every widening and push. That suits unattended jobs; it makes interactive work hard (section 11).
9. **It is per box.** Node, a pinned Claude Code, AXIS, the router, DefenseClaw, the microVM artifacts and an env script are set up on each machine. There is no management plane, fleet view or signed policy distribution.
10. **It covers few harnesses.** It has been shown with Claude Code and one demo harness, each needing its tools turned off and its MCP pointed at the GAS gateway.

The GAS gateway sees the whole conversation, so issues 2, 3 and part of 6 are in how GAS calls DefenseClaw, not in
the GAS architecture as such; section 7 fixes them for agents without a connector. Issues 1, 5 and 7 need the
agent's own hooks, so only a native connector fixes them (section 6). Section 6.4 covers issue 4.

## 3. Goals and non-goals

**Goals**
- Every agent with a native connector keeps its harness intact and gets DefenseClaw's full session view: verified user and agent identity, per-group policy, multi-turn context, chains, correlation, intent, admission scanning, one telemetry schema.
- AXIS isolation for those agents, per session, per tool call or both, chosen by the admin, with DefenseClaw's verdict picking each call's AXIS policy.
- Agents without a connector keep working through GAS, with DefenseClaw judging more than single commands.
- One record per action in the customer's SIEM, whichever case ran it.
- Policy set once in Cisco Security Cloud Control and delivered to every machine as a signed bundle.
- Several people on one machine, each under their own profile and their own AXIS sandboxes.

**Non-goals**
- Replacing the GAS gateway, broker or ledger for agents without a connector.
- Defending a machine from its own administrator, a compromised kernel or hypervisor, or a compromised model provider (out of scope for GAS and for DefenseClaw).
- AXIS internals: the design assumes AXIS provides the isolation it describes.

## 4. Background: GAS and DefenseClaw today

### 4.1 GAS as built

**Architecture**

```
╔═ Host: Strix Halo deskside (Linux) ══════════════════════════════════════════════════════════════╗
║                                                                                                  ║
║                                 ┌─ GAS gateway ──────────────┐                                   ║
║ ┌─────────────────────┐ prompts │ Inference plane            │  asks       ┌───────────────────┐ ║
║ │ Claude Code         │────────▶│   router, turn envelope    │────────────▶│ DefenseClaw 1.0.2 │ ║
║ │ built-in tools off  │         │   result screen, taint     │             │ unmanaged,        │ ║
║ │ pinned version      │ run tool│ Tool plane                 │  verdict    │ side scanner      │ ║
║ │                     │────────▶│   the only tool: run       │◀────────────│                   │ ║
║ └─────────────────────┘         │   approver, egress hop     │             └───────────────────┘ ║
║                                 │                            │                                   ║
║                                 └────────────────────────────┘                                   ║
║                                      │         │         │                                       ║
║                                      │         │ commits │                                       ║
║                                      │         ▼         │                                       ║
║ ┌─────────────────────┐              │ ┌───────────────┐ │             ┌───────────────────────┐ ║
║ │ Model               │  completions │ │ Broker        │ │  records    │ SQLite ledger         │ ║
║ │ Lemonade (local)    │◀─────────────┘ │ own uid,      │ └────────────▶│ one receipt per call  │ ║
║ │ or a frontier API   │                │ leases        │               │ copy to Splunk        │ ║
║ └─────────────────────┘                └───────────────┘               └───────────────────────┘ ║
║                                                │                                                 ║
║                                                │ runs the call                                   ║
║                                                ▼                                                 ║
║         ┌─ Session sandbox: Firecracker microVM, no network, no host mount ────────────┐         ║
║         │                                                                              │         ║
║         │  ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐      │         ║
║         │  │ AXIS, call 1       │  │ AXIS, call 2       │  │ AXIS, call 3       │  ... │         ║
║         │  │ fresh, then killed │  │ fresh, then killed │  │ fresh, then killed │      │         ║
║         │  └────────────────────┘  └────────────────────┘  └────────────────────┘      │         ║
║         └──────────────────────────────────────────────────────────────────────────────┘         ║
║                                                                                                  ║
╚══════════════════════════════════════════════════════════════════════════════════════════════════╝
```

| Part | What it does |
|---|---|
| **Claude Code** | The agent. `claude_job.sh` launches it headless (`claude -p`), pinned at 2.1.121, with its built-in tools off, so it can act only through the GAS gateway's tool |
| **GAS gateway** | One daemon on port 13400. The inference plane forwards completions to the model, classifies each user turn into an envelope (ReadOnly, ExecuteLocal or WriteCapable), screens tool results and taints the session. The tool plane serves the only tool, `mcp__axis__run`, and holds the approver, the host egress hop (a parsed git push) and the credential proxy |
| **Model** | Lemonade serves a local model on the deskside. The vLLM Semantic Router, consulted for each prompt, can send a hard prompt to a frontier API instead |
| **DefenseClaw** | The policy authority for each command: version 1.0.2, unmanaged, per user, regex rules plus the AMD pack |
| **Broker** | Runs on its own uid. Holds the work-root lease and each turn's child lease, and is the only writer of the ledger |
| **Session sandbox** | A Firecracker microVM with no network interface and no host mount, kept warm for the session |
| **AXIS** | A fresh Landlock, seccomp and network-namespace sandbox for each call, under the envelope's pinned policy. Every process of the call is killed when it ends |
| **Ledger** | SQLite, one receipt per call. Splunk keeps a witness copy |

**Flow of one call**

```
 ┌─────────────┐        ┌─────────────┐        ┌─────────────┐      ┌───────────────┐    ┌────────┐
 │ Claude Code │        │ GAS gateway │        │ DefenseClaw │      │ Broker + AXIS │    │ Ledger │
 └─────────────┘        └─────────────┘        └─────────────┘      └───────────────┘    └────────┘
        │                      │                      │                     │                 │
        │ 1  user turn         │                      │                     │                 │
        │─────────────────────▶│                      │                     │                 │
        │                      │ 2  prompt check      │                     │                 │
        │                      │─────────────────────▶│                     │                 │
        │ 3  run(command)      │                      │                     │                 │
        │─────────────────────▶│                      │                     │                 │
        │                      │ 4  Bash command      │                     │                 │
        │                      │─────────────────────▶│                     │                 │
        │                      │ 5  allow or block    │                     │                 │
        │                      │◀─────────────────────│                     │                 │
        │                      │ 6  commit and run    │                     │                 │
        │                      │──────────────────────┼────────────────────▶│                 │
        │                      │ 7  output, exit      │                     │                 │
        │                      │◀─────────────────────┼─────────────────────│                 │
        │                      │ 8  receipt           │                     │                 │
        │                      │──────────────────────┼─────────────────────┼────────────────▶│
        │ 9  result            │                      │                     │                 │
        │◀─────────────────────│                      │                     │                 │
        │                      │                      │                     │                 │
```

1. The user's turn reaches the GAS gateway, which classifies it into an envelope; the broker mints that turn's lease.
2. The GAS gateway sends the prompt to DefenseClaw on its generic route, as a message.
3. Claude Code calls `mcp__axis__run` with a shell string.
4. The GAS gateway sends the string to DefenseClaw as a Claude Code `Bash` pre-tool event.
5. DefenseClaw answers. A refusal never reaches AXIS, and no answer means refuse.
6. The broker checks the lease and commits the call; AXIS runs it in the microVM under the envelope's policy.
7. The output and exit code come back. The GAS gateway screens the result and may taint the session.
8. The ledger records one receipt.
9. Claude Code gets the result.

### 4.2 DefenseClaw enterprise-managed

**Architecture**

```
  ┌──────────────────────────────────────────┐        ┌──────────────────────────────────────────┐
  │ Cisco Security Cloud Control             │        │ MDM: Intune, Jamf and others             │
  │ policy, signed bundles, fleet view       │        │ installs the packages and settings       │
  └──────────────────────────────────────────┘        └──────────────────────────────────────────┘
              │                   ▲                                         │ installs
              │ bundles           │ status                                  ▼
╔═ Managed endpoint: Linux ════════════════════════════════════════════════════════════════════════╗
║                                                                                                  ║
║ ┌─ Admin side: root and service accounts ─────┐  ┌─ User session: runs as the person ──────────┐ ║
║ │                                             │  │                                             │ ║
║ │ ┌─────────────────────────────────────────┐ │  │  ┌───────────────────────────────────────┐  │ ║
║ │ │ Management sidecar (root)               │ │  │  │ Sandbox daemon (per user)             │  │ ║
║ │ │ applies bundles through the CLI         │ │  │  │ relays hooks, egress proxy            │  │ ║
║ │ └─────────────────────────────────────────┘ │  │  └───────────────────────────────────────┘  │ ║
║ │           │                                 │  │                                             │ ║
║ │           ▼                                 │  │                                             │ ║
║ │ ┌────────────────┐ ┌──────────────────────┐ │  │                                             │ ║
║ │ │ Lifecycle      │ │ Guardian, enumerator │ │  │                                             │ ║
║ │ │ ensure, verify │ │ sensor helper        │ │  │                                             │ ║
║ │ └────────────────┘ └──────────────────────┘ │  │  ┌─ AXIS sandbox (admin sets the scope) ─┐  │ ║
║ │           │                                 │  │  │                                       │  │ ║
║ │           ▼                                 │  │  │  per session, per tool call, or both  │  │ ║
║ │ ┌─────────────────────────────────────────┐ │  │  │                                       │  │ ║
║ │ │ Admin-owned config                      │ │  │  │                                       │  │ ║
║ │ │ config.yaml, packs, secrets             │ │  │  │                                       │  │ ║
║ │ └─────────────────────────────────────────┘ │  │  │                                       │  │ ║
║ │           │                                 │  │  │                                       │  │ ║
║ │           ▼                                 │  │  │                                       │  │ ║
║ │ ┌─────────────────────────────────────────┐ │  │  │  ┌──────────────────────────────────┐ │  │ ║
║ │ │ DefenseClaw gateway (service account)   │◀─────────│ AI agent: Claude Code, Codex     │ │  │ ║
║ │ │ identity, profile, rules, chains,       │ │  │  │  │ defenseclaw-hook on every event  │ │  │ ║
║ │ │ correlation, judge, admission, audit    │─────────▶│                                  │ │  │ ║
║ │ └─────────────────────────────────────────┘ │  │  │  └──────────────────────────────────┘ │  │ ║
║ │           │                     │           │  │  └───────────────────────────────────────┘  │ ║
║ └───────────│─────────────────────│───────────┘  └─────────────────────────────────────────────┘ ║
║             │ records             │ content checks, with a key                                   ║
╚═════════════│═════════════════════│══════════════════════════════════════════════════════════════╝
              │                     │
              ▼                     ▼
    ┌──────────────────────┐  ┌────────────────────────────┐
    │ Your SIEM            │  │ Cisco AI Defense           │
    └──────────────────────┘  └────────────────────────────┘
```

| Part | What it does |
|---|---|
| **Cisco Security Cloud Control** | The management plane. The admin sets policy per directory group, including which agents must run in AXIS and at what scope. Policy is signed into bundles with the tenant's key. The fleet view shows devices, connectors and identities |
| **MDM** | Distribution only: installs the DefenseClaw and sidecar packages, the device certificate and the sidecar's settings (tenant, device API address, trust anchors). Intune, Jamf and others |
| **Management sidecar** | A root service on the endpoint. It pulls signed bundles and credentials from Security Cloud Control and applies them through DefenseClaw's own CLI (section 4.3) |
| **Lifecycle** | Runs as root: `ensure`, `verify`, `repair`, `uninstall`. Applies each bundle as one transaction, with rollback |
| **Guardian, enumerator, sensor helper** | Root services. They put DefenseClaw's hooks back every minute, find the users every five minutes, and answer discovery questions (agents, IDE plugins, MCP servers) |
| **Admin-owned config** | `config.yaml`, policy packs by digest, secrets, and the agent machine policy that registers DefenseClaw's hooks. Only the lifecycle writes it |
| **DefenseClaw gateway** | Its own service account, on `127.0.0.1:18970`. Takes the caller's uid or SID from the kernel, picks the profile from the OS groups, and decides with rules, parsed-command proofs, the 26 chains, session correlation and the judge. Also scans skills, MCP servers and plugins before they load, and keeps the audit |
| **AI agent and hook** | Run as the person, with the harness unchanged. The admin-owned `defenseclaw-hook` sends every event: prompt, pre-tool, post-tool, sub-agent, stop |
| **Sandbox daemon and AXIS sandbox** | The per-user daemon starts the agent in AXIS at the scope the profile sets, runs the egress proxy, and relays every hook to the DefenseClaw gateway |
| **SIEM, Cisco AI Defense** | One record per event goes to the customer's destinations (OTLP, Splunk HEC, file, webhook). AI Defense adds content checks when a key is stored |

The two arrows between the agent and the DefenseClaw gateway are the trust boundary: the hook asks, and the DefenseClaw gateway answers
allow, ask or block. With AXIS, the daemon relays both.

**Flow of one tool call**

```
  ┌──────────┐    ┌──────────────────┐   ┌─────────────────────┐   ┌──────────────────┐    ┌──────┐
  │ AI agent │    │ defenseclaw-hook │   │ DefenseClaw gateway │   │ Tool, in sandbox │    │ SIEM │
  └──────────┘    └──────────────────┘   └─────────────────────┘   └──────────────────┘    └──────┘
        │                   │                       │                        │                 │
        │ 1  user prompt    │                       │                        │                 │
        │──────────────────▶│                       │                        │                 │
        │                   │ 2  prompt event       │                        │                 │
        │                   │──────────────────────▶│                        │                 │
        │ 3  tool call      │                       │                        │                 │
        │──────────────────▶│                       │                        │                 │
        │                   │ 4  pre-tool event     │                        │                 │
        │                   │──────────────────────▶│                        │                 │
        │                   │ 5  allow, ask, block  │                        │                 │
        │                   │◀──────────────────────│                        │                 │
        │ 6  verdict        │                       │                        │                 │
        │◀──────────────────│                       │                        │                 │
        │ 7  runs the tool  │                       │                        │                 │
        │───────────────────┼───────────────────────┼───────────────────────▶│                 │
        │ 8  result         │                       │                        │                 │
        │◀──────────────────┼───────────────────────┼────────────────────────│                 │
        │ 9  tool result    │                       │                        │                 │
        │──────────────────▶│                       │                        │                 │
        │                   │ 10  post-tool event   │                        │                 │
        │                   │──────────────────────▶│                        │                 │
        │                   │                       │ 11  one record         │                 │
        │                   │                       │────────────────────────┼────────────────▶│
        │                   │                       │                        │                 │
```

- **1–2.** The user's prompt goes to the DefenseClaw gateway, which keeps it as the turn's request for intent checks.
- **3–4.** Before a tool runs, the hook sends the structured call: Bash, Read, Edit, WebFetch, an MCP tool or a sub-agent task. The DefenseClaw gateway takes the caller's uid or SID from the kernel, never from the request.
- **5–6.** The DefenseClaw gateway checks the call against the person's profile, the session's earlier prompts, calls and results, the chains and the judge, and answers. A managed install fails closed when the DefenseClaw gateway cannot answer.
- **7–8.** The tool runs only if allowed, inside AXIS at the scope the profile sets.
- **9–10.** The result goes to the DefenseClaw gateway: output scanning, and the evidence for result-backed chains.
- **11.** Each decision becomes one record with user, agent, session, device and the effective policy digest.

### 4.3 How policy reaches the machine: Security Cloud Control and the sidecar

Security Cloud Control decides policy, the MDM only distributes, the sidecar is the only part
that talks to the cloud, and DefenseClaw is the only part that enforces.

- **The sidecar is a courier, not a trust root.** DefenseClaw verifies every bundle's signature against trust anchors the MDM installed, and refuses a bundle signed for another tenant, before it applies anything. A compromised sidecar can delay policy but cannot forge it.
- **One authenticated connection.** The sidecar pulls from Security Cloud Control's device API with a device certificate (mutual TLS). Its heartbeat reports DefenseClaw's status: the applied bundle version, the effective policy digest, and the agent sessions waiting for a restart.
- **No new listener on the machine.** DefenseClaw adds no server or port for the sidecar. The sidecar runs DefenseClaw's existing `enterprise` commands with `--json` output against a published contract (JSON Schemas and contract tests), and each change returns a receipt id.
- **Controlled rollout.** In report-only mode the cloud shows what a bundle would change before it is enforced; managed mode applies it. Agent sessions that need a restart after a change are told first, then stopped in a window the admin sets.
- **Status.** In development. Piloted on Linux (RHEL 9 joined to Active Directory) and macOS; the Windows packages exist but have not run live.

For a GAS deskside, AMD's admins set DefenseClaw policy, including the AMD pack and the AXIS settings, in Security
Cloud Control, and each box receives it through its sidecar. The connection in detail is in Appendix B, and what
crosses the network boundary in Appendix A.

## 5. Proposed design

### 5.1 One question

```


                                          ┌────────────────────────────────────────────────────────┐
┌────────────────────────────────┐  yes   │ DefenseClaw wraps the agent through its own hooks;     │
│ Does the agent have a          │───────▶│ AXIS per session, per tool call or both (section 6)    │
│ native DefenseClaw connector?  │        └────────────────────────────────────────────────────────┘
└────────────────┬───────────────┘
                 │
                 │
                 │                  no    ┌────────────────────────────────────────────────────────┐
                 └───────────────────────▶│ The GAS gateway, with DefenseClaw checking each        │
                                          │ prompt and command (section 7)                         │
                                          └────────────────────────────────────────────────────────┘
```

| | With a native connector | Without a native connector |
|---|---|---|
| **The agent** | Runs as it is, with its own tools and settings | Runs through the GAS gateway, as GAS requires |
| **DefenseClaw** | Inline, through the agent's own hooks | Called by GAS for each prompt, command and result, in one session |
| **Isolation** | AXIS per session, per tool call or both, set by the admin | GAS's microVM per session and AXIS per call |
| **Details** | Section 6 | Section 7 |

### 5.2 The same in both cases

- **One DefenseClaw install per machine, managed.** The standalone profile, installed by MDM, policy from Security Cloud Control through the sidecar, in action mode, with the default packs plus the AMD pack and the LLM judge on.
- **The AMD pack decides in both cases,** so the same rule ids appear in every decision and every record.
- **One record per action** in the SIEM, joining GAS's receipt and DefenseClaw's record (section 8).

### 5.3 One policy: DefenseClaw coordinates, AXIS and GAS enforce where they are stronger

AMD has already written its GAS rules as a DefenseClaw rule pack: `platforms/halo/defenseclaw_rules_amd.yaml`, 11
rules (a download piped into a shell, raw sockets, credential paths, audit tampering, history rewrites and force
pushes, prompt exfiltration and hidden instructions), each a CEL expression over DefenseClaw's command parse. The
integration builds on that: one policy, authored once; one coordinator that decides; and each part of the
enforcement handed to the layer that does it best.

```
          ┌──────────────────────────────────────────────────────────────────────────────┐
          │ Cisco Security Cloud Control: one policy                                     │
          │ profiles per group, AMD pack, AXIS envelopes, delegation rules               │
          └──────────────────────────────────────────────────────────────────────────────┘
                                                  │
                                                  │ one signed bundle
                                                  ▼
          ┌──────────────────────────────────────────────────────────────────────────────┐
          │ DefenseClaw gateway: the coordinator                                         │
          │ decides allow, ask or block; picks the envelope; names the delegate          │
          └──────────────────────────────────────────────────────────────────────────────┘
               │                      │    ▲                 │                      │
               │                      │    │ denials         │                      │
               │                      │    │                 │                      │
               ▼                      ▼    │                 ▼                      ▼
     ┌───────────────────┐  ┌───────────────────┐  ┌───────────────────┐  ┌───────────────────┐
     │ Agent hooks       │  │ AXIS              │  │ GAS egress hop    │  │ GAS approver      │
     │ tool decisions,   │  │ files, syscalls,  │  │ a git push bound  │  │ a second person   │
     │ seen by the agent │  │ network per call  │  │ to one ref        │  │ for high risk     │
     └───────────────────┘  └───────────────────┘  └───────────────────┘  └───────────────────┘
```

**Who decides, and who enforces**

| Policy question | Decided by | Enforced by | Why there |
|---|---|---|---|
| **Who is acting, and which profile applies** | DefenseClaw: uid from the kernel, directory groups | DefenseClaw | Only the DefenseClaw gateway has verified identity |
| **May a skill, MCP server or plugin load** | DefenseClaw admission scan | DefenseClaw, before the agent loads it | Needs the agent's own load events |
| **May this tool call run: allow, ask or block** | DefenseClaw: the AMD pack and the default packs, chains, correlation, the judge with the turn's request | DefenseClaw's hook, in the agent's own UI | Needs the session's history and the agent's tool call id |
| **What the call may touch: files, syscalls, network** | DefenseClaw picks the envelope | **AXIS** | Enforced in the kernel, so it holds even when the command string is obfuscated |
| **What the session may touch** | The profile | **AXIS**, the session sandbox | Containment when any decision is wrong |
| **A push to a remote** | DefenseClaw: which remotes and refs, per group | **GAS egress hop:** a parsed git push with a single-use grant bound to one ref | Narrower than any network allowlist |
| **Credentials for a push or a provider** | The profile names which | **GAS credential proxy:** a sealed handle, unsealed on the host | The secret never enters the sandbox |
| **A high-risk widening** (a force push, a WriteCapable turn in production) | DefenseClaw marks it "requires approval": the profile maps the AMD pack's force-push and history-rewrite rules to an approval, as GAS's AMD engine holds them today | **GAS approver:** another person approves; self-approval is refused | Separation of duties |
| **Narrowing after untrusted input** | DefenseClaw: correlation and taint | **AXIS:** later calls capped at ExecuteLocal | A finding narrows privilege instead of only raising an alert |
| **The record** | DefenseClaw, one record per event | Plus GAS's receipt wherever a GAS component acted, joined by `tool_use_id` | One trail per call |

**How it fits together**
- **One source.** Security Cloud Control holds the profiles, the AMD pack, the AXIS envelope policies (GAS's three, plus Service) and the delegation rules. They ship in one signed bundle, so the rules DefenseClaw evaluates and the AXIS policies the kernel enforces cannot drift apart. Every record carries the bundle's digest and the AXIS policy digest.
- **One decision, several enforcers.** For each call the DefenseClaw gateway answers with the action, the envelope and, where needed, a delegate: the egress hop, the approver or the credential proxy. The hook, the exec shim and the sandbox daemon hand each part to its enforcer.
- **Tighten only.** Any layer can refuse, and no layer can overrule another layer's refusal. An AXIS denial stands even when DefenseClaw allowed the call, a DefenseClaw block stands whatever the envelope, and an approver can widen only up to the admin's ceiling.
- **Enforcement feeds back.** An AXIS denial (a blocked read of `~/.ssh`, a refused socket) comes back to the DefenseClaw gateway as an event. Repeated denials become a finding and can taint the session, so what the kernel saw informs the next decision.
- **The same policy without a connector.** Agents without a native connector go through the GAS gateway, which asks DefenseClaw under the same bundle (section 7). The AMD rules, the envelopes and the approver are the same in both cases.

## 6. With a native connector: DefenseClaw + AXIS sandbox

### 6.1 Isolation is an admin setting

The admin chooses the isolation per directory group and agent in Security Cloud Control, and can require it for an
agent (an agent that cannot get it is refused). The setting name below is a proposal.

| `sandbox.isolation` | What AXIS isolates | Gives | Costs |
|---|---|---|---|
| **`session`** | The agent and everything it starts, in one AXIS sandbox for the session: only the workspace and named paths, seccomp, network only through the egress proxy | Contains the agent itself; dev servers and background processes keep working | Processes and the network policy last the whole session |
| **`tool_call`** | Each shell call, in a fresh AXIS sandbox under the envelope DefenseClaw picks for it. The agent itself is not in a sandbox | Per-call privilege, no network for untrusted calls, nothing outlives a call | The agent process and its native file tools are checked by hooks but not contained |
| **`both`** (recommended for AMD) | The agent in a session sandbox, and each shell call in its own AXIS sandbox inside it | Both of the above; the same two boundaries GAS has, with the harness intact | About 20 ms per shell call; network follows the call |

### 6.2 Proposed architecture

The whole deskside, with isolation set to `both`. Everything in the GAS box is GAS as built. With `session` there
is no exec shim and no per-call AXIS; with `tool_call` there is no session sandbox around the agent.

```
╔═ Strix Halo deskside: the joint design ══════════════════════════════════════════════════════════╗
║                                                                                                  ║
║ ┌─ DefenseClaw (admin side) ─┐   ┌─ GAS services (host) ───────────────────────────────────────┐ ║
║ │ DefenseClaw gateway        │   │                                                             │ ║
║ │ decides every event,       │   │ ┌─ GAS gateway ──────────────┐    ┌───────────────────────┐ │ ║
║ │ picks the envelope,        │   │ │ Inference plane            │    │ Model                 │ │ ║
║ │ names the delegate         │   │ │ semantic router,           │───▶│ Lemonade (local)      │ │ ║
║ │                            │   │ │ turn envelope, taint       │    │ or a frontier API     │ │ ║
║ │ LLM judge on Lemonade      │   │ └────────────────────────────┘    └───────────────────────┘ │ ║
║ │ records to your SIEM       │   │ ┌───────────────────┐    ▲            ┌───────────────────┐ │ ║
║ │                            │   │ │ Egress hop,       │    │            │ Ledger            │ │ ║
║ │                            │────▶│ credential proxy, │    │            │ copy to Splunk    │ │ ║
║ │                            │   │ │ approver          │    │            └───────────────────┘ │ ║
║ │                            │   │ └───────────────────┘    │                                  │ ║
║ └────────────────────────────┘   └──────────────────────────│──────────────────────────────────┘ ║
║                         ▲  │                                │                                    ║
║                         │  │                                │ completions                        ║
║ ┌─ Session: the person ─│──│────────────────────────────────│──────────────────────────────────┐ ║
║ │                       │  │                                │                                  │ ║
║ │                       │  ▼     ┌─ AXIS session sandbox ───│────────────────────────────────┐ │ ║
║ │ ┌──────────────────────────┐   │                          │                                │ │ ║
║ │ │ Sandbox daemon           │   │  ┌──────────────────────────────────────────┐             │ │ ║
║ │ │ hook relay, egress proxy │◀─────│ AI agent + its hook                      │             │ │ ║
║ │ └──────────────────────────┘   │  │ harness intact: native tools, skills     │             │ │ ║
║ │                                │  └──────────────────────────────────────────┘             │ │ ║
║ │                                │               │                                           │ │ ║
║ │                                │               ▼                                           │ │ ║
║ │                                │  ┌────────────────────────┐    ┌────────────────────────┐ │ │ ║
║ │                                │  │ DefenseClaw exec shim  │───▶│ AXIS, per shell call   │ │ │ ║
║ │                                │  └────────────────────────┘    └────────────────────────┘ │ │ ║
║ │                                └───────────────────────────────────────────────────────────┘ │ ║
║ └──────────────────────────────────────────────────────────────────────────────────────────────┘ ║
║                                                                                                  ║
╚══════════════════════════════════════════════════════════════════════════════════════════════════╝
```

- **The GAS services stay as built.** `defenseclaw sandbox run` points the agent's model endpoint at the GAS gateway, so completions still go through its inference plane: the semantic router sends each prompt to Lemonade on the deskside or to a frontier API, the turn is classified into an envelope, and results are screened for taint. The egress hop, credential proxy, approver and ledger run on the host as today.
- **The DefenseClaw gateway** runs on the admin side and decides every event. It reads the person's uid from the kernel; nothing the sandbox sends is trusted as identity. It hands pushes, credentials and high-risk widening to the GAS services (section 5.3). Its LLM judge runs on Lemonade, so prompts and code stay on the machine.
- **The sandbox daemon** runs as the person. It starts AXIS at the scope the profile sets, relays the agent's hooks to the DefenseClaw gateway (a broken relay fails closed), and runs the egress proxy, which lets connections reach only the profile's hosts.
- **The exec shim** sits between the agent and the shell. Every shell call goes through it and runs in its own AXIS sandbox, under the envelope the DefenseClaw gateway picked.
- **The agent** keeps its harness: native tools, project memory, skills, plugins and IDE integration. It works on a copy of the project, with only the model credentials the profile allows.
- **Changes come back** with `defenseclaw sandbox pull`, as a verified git bundle. Files that would run on the host are flagged, with undo.

### 6.3 Flow of one shell call

```
  ┌──────────┐          ┌───────────┐      ┌─────────────────────┐      ┌───────────┐
  │ AI agent │          │ Exec shim │      │ DefenseClaw gateway │      │ AXIS call │
  └──────────┘          └───────────┘      └─────────────────────┘      └───────────┘
        │                     │                       │                       │
        │ 1  pre-tool event   │                       │                       │
        │─────────────────────┼──────────────────────▶│                       │
        │ 2  decision         │                       │                       │
        │◀────────────────────┼───────────────────────│                       │
        │ 3  shell command    │                       │                       │
        │────────────────────▶│                       │                       │
        │                     │ 4  fetch decision     │                       │
        │                     │──────────────────────▶│                       │
        │                     │ 5  same decision      │                       │
        │                     │◀──────────────────────│                       │
        │                     │ 6  axis run --policy  │                       │
        │                     │───────────────────────┼──────────────────────▶│
        │                     │ 7  output; reaped     │                       │
        │                     │◀──────────────────────┼───────────────────────│
        │ 8  result           │                       │                       │
        │◀────────────────────│                       │                       │
        │ 9  post-tool event  │                       │                       │
        │─────────────────────┼──────────────────────▶│                       │
        │                     │                       │                       │
```

**One decision, two enforcement points.** The DefenseClaw gateway decides once, at the pre-tool hook. The exec shim does not
decide anything; it makes sure the decision is applied, because the agent cannot skip it.

| | Pre-tool hook (steps 1–2) | Exec shim (steps 3–7) |
|---|---|---|
| **Job** | Where the DefenseClaw gateway **decides**: allow (with an envelope), ask or block | Where the decision is **enforced**: the command runs in AXIS under that envelope, or not at all |
| **What it knows** | Everything: the person, the agent and chat, the tool call's id and structured arguments, the turn's request, the session's history | Only the command and the session it belongs to |
| **What the agent sees** | A block or an ask, with the rule and reason, in its own UI | Only the command's result |
| **If it is skipped** | The hook could not start, or the agent ran a shell another way: the shim finds no decision, so the DefenseClaw gateway judges the command then (step 4); no answer means refuse | Cannot be skipped: it is the agent's shell |

- **1–2.** The pre-tool hook sends the call through the relay; the DefenseClaw gateway decides: allow with an envelope, ask or block.
- **3–5.** The shell call reaches the exec shim, which fetches that decision for this command in this session. If there is none, the DefenseClaw gateway judges the command now.
- **6–7.** The shim runs `axis run --policy <envelope> -- bash -c "<command>"`. `LD_*`, `BASH_ENV` and `GCONV_PATH` are removed, and the call's processes are reaped when it ends unless its envelope keeps them.
- **8–9.** The result goes back to the agent, and the post-tool hook sends it to the DefenseClaw gateway.

Native file tools (Read, Edit, Write) and WebFetch follow the same hook steps (1–2 and 9) without the shim.

### 6.4 Several people on one machine

A shared build server or a shared deskside works the same way: one DefenseClaw gateway for the machine, and each
person's agents under that person's profile and in that person's AXIS sandboxes.

```
╔═ One managed endpoint, several people ═══════════════════════════════════════════════════════════╗
║                                                                                                  ║
║  ┌─ DefenseClaw gateway (admin side) ─────────────────────────────────────────────────────────┐  ║
║  │ One DefenseClaw gateway for the machine: uid from the kernel -> directory group -> profile │  ║
║  │   developers: observe, isolation session                                                   │  ║
║  │   contractors: block, isolation both, egress only to the build mirror                      │  ║
║  │                                                                                            │  ║
║  └────────────────────────────────────────────────────────────────────────────────────────────┘  ║
║                    ▲       │                                        ▲       │                    ║
║                    │    hooks as alice                              │    hooks as bob            ║
║                    │       ▼                                        │       ▼                    ║
║  ┌─ alice's session (developers) ────────────┐    ┌─ bob's session (contractors) ─────────────┐  ║
║  │                                           │    │                                           │  ║
║  │ ┌───────────────────────────────────────┐ │    │ ┌───────────────────────────────────────┐ │  ║
║  │ │ Sandbox daemon, runs as alice         │ │    │ │ Sandbox daemon, runs as bob           │ │  ║
║  │ └───────────────────────────────────────┘ │    │ └───────────────────────────────────────┘ │  ║
║  │                                           │    │                                           │  ║
║  │ ┌─ AXIS ────────────────────────────────┐ │    │ ┌─ AXIS ────────────────────────────────┐ │  ║
║  │ │ Claude Code, in alice's AXIS sandbox  │ │    │ │ Codex, in bob's AXIS sandbox          │ │  ║
║  │ │ isolation: session                    │ │    │ │ isolation: both                       │ │  ║
║  │ │ only alice's workspace and files      │ │    │ │ only bob's workspace and files        │ │  ║
║  │ │                                       │ │    │ │                                       │ │  ║
║  │ └───────────────────────────────────────┘ │    │ └───────────────────────────────────────┘ │  ║
║  └───────────────────────────────────────────┘    └───────────────────────────────────────────┘  ║
║                                                                                                  ║
╚══════════════════════════════════════════════════════════════════════════════════════════════════╝
```

- **Who is acting comes from the kernel.** The DefenseClaw gateway reads each caller's uid, finds the person's directory groups, and picks the profile. Identity is never taken from what a person or an agent sends.
- **Each person's sandboxes run as that person.** Their daemon, their AXIS sandboxes and their egress proxy run under their own account, so one person's agent cannot reach another person's files, sessions or network grants.
- **Isolation is per group.** In the example, developers get a session sandbox and contractors get both, with egress only to the build mirror, on the same machine at the same time.
- **Asks and approvals are per person.** One person approving an ask never loosens another person's policy, and no one can loosen the organization's floor.
- **Each person sees only their own policy.** `defenseclaw policy explain` shows the caller's own effective profile; admins see every group in Security Cloud Control.
- **Records carry the person.** Every record names the person (with its assurance), the agent and the session, so the SIEM can separate them.
- **Group changes apply to running sessions.** When a person's group changes, the DefenseClaw gateway re-matches their live sessions; a change only tightens a running sandbox.

### 6.5 A verdict picks an envelope

With per-call AXIS, an allow also says *how* the call runs. The DefenseClaw gateway picks the envelope from five inputs:
- the profile's floor for this person and agent;
- GAS's classification of the turn (ReadOnly, ExecuteLocal or WriteCapable), as the starting point;
- the user's request in this turn (the same intent signal the judge uses);
- the session's state: untrusted input seen, a finding, a partial lethal-trifecta pattern;
- the command itself, for example whether it runs repository code (tests, install scripts, builds).

| Envelope | Files | Network | Processes after the call | Typical calls |
|---|---|---|---|---|
| **ReadOnly** | Read the workspace | None | Reaped | `grep`, `cat`, `git log`, `ls` |
| **ExecuteLocal** | Write the workspace | None | Reaped | Tests, builds, repository scripts, installs from a cache or mirror |
| **WriteCapable** | Write the workspace | The profile's hosts, through the egress proxy | Reaped | `git push`, installs from a registry |
| **Service** | Write the workspace | Loopback, plus the profile's hosts if it allows | Kept for the session, listed in `sandbox status`, stopped on taint | Dev servers, watchers |

The first three use GAS's names so the AMD policies map one to one. Service is a DefenseClaw addition, so dev servers
keep working.

**Rules**
- **Narrowing needs no one; widening is an ask,** within the admin's limits.
- **Taint narrows the session.** After untrusted input, or when correlation fires, later calls are capped at ExecuteLocal with no network until the user (within limits) or the GAS approver clears it. This is GAS's taint downgrade, enforced by DefenseClaw.
- **No verdict, no run.** The shim runs a command only with a verdict for it. If the hook never sent one (the hook could not start, or the agent ran the shell some other way), the shim asks the DefenseClaw gateway itself; if the DefenseClaw gateway does not answer, the call is refused.
- **Matching the verdict to the call.** The shim cannot see the agent's `tool_use_id`. The DefenseClaw gateway matches the shim's request to the pre-tool verdict it just gave in the same session for the same command; anything else is judged afresh. Nested shells inside an AXIS call are already contained and run directly.

### 6.6 What stays outside per-call AXIS

- **Native file tools and WebFetch** run in the agent process. The hook judges them, and with `session` or `both` the session sandbox contains them. GAS turns these tools off instead; this design keeps them for agent quality.
- **MCP servers the agent starts** live for the session, inside the session sandbox when there is one. (In GAS, outside MCP servers run on the host, outside every sandbox.)
- **The agent process itself** is long-lived. With `session` or `both` it runs inside the session sandbox; in GAS it runs on the host with its tools turned off.

### 6.7 What DefenseClaw inline adds

| Capability | What it gives |
|---|---|
| **The harness, intact** | Native tools, sub-agents, project memory, skills, plugins and IDE extensions keep working; nothing is turned off to get control |
| **Agent identity** | Stable ids per agent install (`agt-…`), per chat (`ais-…`) and per sub-agent, derived from facts the DefenseClaw gateway verifies, never from what the agent claims |
| **User identity** | The OS user the agent runs as (uid or SID), joined to directory groups |
| **Per-user and per-group policy** | Profiles by group, for example developers observe and contractors block on the same host, set in Security Cloud Control |
| **Multi-turn context** | A bounded per-session buffer of prompts, calls and results, driven by the agent's own turn events |
| **Bounded attack chains** | 26 ordered tool-call chains, for example secret read then egress, download then execute the same artifact, credential dump then remote exec as the same principal. 4 of them block today (staged reverse-shell persistence, the AD CS and Kerberos chains, and a sensitive SQLite read then an unbounded delete of the same table); the other 22 raise a CRITICAL or HIGH finding with the evidence. Several are result-backed: the result of call N is the evidence for call M |
| **Session correlation** | Ordered patterns over one session's findings, for example the lethal trifecta (untrusted input, then sensitive access, then external egress), raised as a CRITICAL finding. This is Meta's Rule of Two measured per session |
| **Intent-aware judging** | The tool-call judge gets the user's request from the same turn's prompt event, so it can ask whether this action fits what the user asked for |
| **Native tool semantics** | Structured arguments for file reads and writes, edits, web fetches, MCP calls and sub-agent tasks |
| **Skills, MCP servers and plugins** | Scanned before the agent loads them, plus discovery of the agents, IDE plugins and MCP servers on the machine |
| **Unified telemetry** | One schema across every supported agent, carrying user, agent, session, device and the effective policy digest |
| **Enterprise operation** | Managed install, signed policy from Security Cloud Control, tamper resistance, verify and repair at scale |

Most of the multi-turn controls detect and alert with evidence rather than block (section 9.3). With per-call AXIS,
a verdict also picks the call's envelope, so the same signals narrow privilege instead of only raising a finding.

### 6.8 DefenseClaw work needed

- **AXIS as the sandbox runtime** for `defenseclaw sandbox run`, with the three isolation settings and a profile key to require them per group and agent.
- **The exec shim,** and a connector change per agent so its shell calls go through the shim (open question 1).
- **The envelope policies,** with AMD's as the starting point, and the rules that pick them.
- **The delegation contract:** a verdict that names an envelope and a delegate, and adapters for the GAS egress hop, approver and credential proxy (section 5.3).
- **AXIS denials as events** to the DefenseClaw gateway, so they feed correlation and taint.

## 7. Without a native connector: GAS gateway + DefenseClaw admission

For agents DefenseClaw has no connector for. The GAS gateway stays the only path, with its own isolation (a
microVM per session and AXIS per call); DefenseClaw stays its policy authority. The change is in what GAS sends and
how DefenseClaw runs.

**Architecture**

```
╔═ GAS deskside: Linux ════════════════════════════════════════════════════════════════════════════╗
║                                                                                                  ║
║                                 ┌─ GAS gateway ──────────────┐                                   ║
║ ┌─────────────────────┐ prompts │ Inference plane            │ every event ┌───────────────────┐ ║
║ │ Agent with no       │────────▶│   router, turn envelope    │────────────▶│ DefenseClaw       │ ║
║ │ DefenseClaw         │         │   result screen, taint     │             │ gateway, managed  │ ║
║ │ connector           │ run tool│ Tool plane                 │  verdict    │ one session       │ ║
║ │                     │────────▶│   the only tool: run       │◀────────────│                   │ ║
║ └─────────────────────┘         │   runs as the person       │             └───────────────────┘ ║
║                                 │                            │                                   ║
║                                 └────────────────────────────┘                                   ║
║                                      │         │         │                                       ║
║                                      │         │ commits │                                       ║
║                                      │         ▼         │                                       ║
║ ┌─────────────────────┐              │ ┌───────────────┐ │             ┌───────────────────────┐ ║
║ │ Model               │  completions │ │ Broker        │ │  records    │ GAS ledger            │ ║
║ │ Lemonade (local)    │◀─────────────┘ │ own uid,      │ └────────────▶│ joined with           │ ║
║ │ or a frontier API   │                │ leases        │               │ DefenseClaw's records │ ║
║ └─────────────────────┘                └───────────────┘               └───────────────────────┘ ║
║                                                │                                                 ║
║                                                │ runs the call                                   ║
║                                                ▼                                                 ║
║         ┌─ Session microVM: no network, no host mount ─────────────────────────────────┐         ║
║         │                                                                              │         ║
║         │  ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐      │         ║
║         │  │ AXIS, call 1       │  │ AXIS, call 2       │  │ AXIS, call 3       │  ... │         ║
║         │  │ fresh, then killed │  │ fresh, then killed │  │ fresh, then killed │      │         ║
║         │  └────────────────────┘  └────────────────────┘  └────────────────────┘      │         ║
║         └──────────────────────────────────────────────────────────────────────────────┘         ║
║                                                                                                  ║
╚══════════════════════════════════════════════════════════════════════════════════════════════════╝
```

The layout is GAS as built (section 4.1). Three things change:
- **DefenseClaw is managed:** version 1.0.4 on the box, policy from Security Cloud Control, action mode, the default packs plus the AMD pack, and the LLM judge on.
- **The caller is the person:** the GAS process that calls DefenseClaw runs as the person, so DefenseClaw reads a verified uid and applies that person's profile.
- **GAS sends one session:** every turn, command and result as events in one session (below), with `DEFENSECLAW_CONSULT=enforce` so prompt verdicts are enforced and no answer means refuse.

**Flow of one call**

```
    ┌───────┐          ┌─────────────┐         ┌─────────────┐      ┌───────────────┐    ┌────────┐
    │ Agent │          │ GAS gateway │         │ DefenseClaw │      │ Broker + AXIS │    │ Ledger │
    └───────┘          └─────────────┘         └─────────────┘      └───────────────┘    └────────┘
        │                     │                       │                     │                 │
        │ 1  user turn        │                       │                     │                 │
        │────────────────────▶│                       │                     │                 │
        │                     │ 2  prompt event       │                     │                 │
        │                     │──────────────────────▶│                     │                 │
        │ 3  run(command)     │                       │                     │                 │
        │────────────────────▶│                       │                     │                 │
        │                     │ 4  pre-run event      │                     │                 │
        │                     │──────────────────────▶│                     │                 │
        │                     │ 5  allow or block     │                     │                 │
        │                     │◀──────────────────────│                     │                 │
        │                     │ 6  commit and run     │                     │                 │
        │                     │───────────────────────┼────────────────────▶│                 │
        │                     │ 7  output, exit       │                     │                 │
        │                     │◀──────────────────────┼─────────────────────│                 │
        │                     │ 8  post-run event     │                     │                 │
        │                     │──────────────────────▶│                     │                 │
        │                     │ 9  receipt            │                     │                 │
        │                     │───────────────────────┼─────────────────────┼────────────────▶│
        │ 10  result          │                       │                     │                 │
        │◀────────────────────│                       │                     │                 │
        │                     │                       │                     │                 │
```

- **1–2.** GAS sends each user turn to DefenseClaw as a prompt event, in the same session as the commands. A session-start event comes first, once.
- **3–5.** The agent calls the run tool, and GAS sends the command as a pre-run event, with GAS's call id as `tool_use_id`. The verdict is enforced; no answer means refuse.
- **6–7.** The broker commits the call and AXIS runs it in the microVM.
- **8.** GAS sends the result as a post-run event for the same `tool_use_id`: output scanning and result-backed chains.
- **9–10.** GAS writes its receipt and returns the result. A session-end event closes the session.

**Limits of this case:** the agent's harness (GAS still turns its tools off), native tool semantics,
agent and sub-agent identity beyond the GAS session, and admission scanning of the agent's own skills and plugins.
Those need a connector. When a customer depends on an agent without one, the DefenseClaw team adds a connector, and
the agent moves to section 6.

**DefenseClaw work for this case:** a named GAS route or connector, so records say "GAS" and not "Claude Code",
with the event mapping above as its contract.

## 8. Telemetry: one record per action

GAS and DefenseClaw each keep their own record: the GAS ledger stays GAS's authority record, and DefenseClaw's
audit stays its own. The SIEM joins them.

| Field | GAS ledger | DefenseClaw record |
|---|---|---|
| Session | `identity.session` (`AXIS_SESSION`) | session id, plus `ais-…` chat id with a native connector |
| Call | harness `tool_use_id` | `tool_use_id` |
| Verdict link | `engine.evaluationId` | `evaluation_id` |
| User | `identity.user` (asserted) | principal with assurance `verified` or `claimed` |
| Agent | — | `agt-…` agent install, `ais-…` chat |
| Lineage | — (a flat list ordered by `seq`) | root, parent and child agent and session ids, so sub-agents sit under their chat |
| Lifecycle | session start and end, LLM requests, tool calls | session start, each prompt, pre-tool, post-tool, sub-agent start and stop, stop |
| Policy | lease, envelope, AXIS `policy_digest` | effective policy digest, profile, rule ids, AXIS envelope |
| Decision | `decision`, `result.exit` | action (allow, ask, block), severity, findings |

Joint work: a field mapping document and a SIEM search that returns the GAS and DefenseClaw rows for one session.

## 9. Security analysis

### 9.1 What the side-scanner design loses

| Capability | DefenseClaw with a native connector | DefenseClaw as GAS side scanner today |
|---|---|---|
| **The harness** | Intact | Built-in tools, memory, settings, skills and plugins off |
| **Agent identity** | `agt-…`, `ais-…` and sub-agents, from verified facts | One caller (the GAS gateway). No agent or chat id |
| **Sub-agents** | Each has its own id under its parent, from the agent's own events | Impossible with built-in tools off; indistinguishable from the parent if allowed |
| **Lifecycle graph** | Every lifecycle event, linked by root, parent and child ids | A flat event list per session |
| **User identity** | The OS user the agent runs as, joined to directory groups | An asserted `AXIS_USER`; one GAS gateway user for every session |
| **Per-user and per-group policy** | Profiles by group, from Security Cloud Control | One rule set for the box |
| **Multi-turn context** | A bounded per-session buffer driven by the agent's turn events | Fragments over two routes under a session id DefenseClaw did not mint, no turn boundaries |
| **Bounded attack chains** | 26 chains, several result-backed | Pre-execution command strings only. A chain that needs a result, or an artifact tracked across calls, cannot fire |
| **Session correlation** | The lethal trifecta and other ordered patterns | GAS enforces a coarser version with taint; DefenseClaw cannot correlate what it never sees joined |
| **Intent-aware judging** | The judge reads the user's request from the same turn | No turn binding; the judge is off in the GAS configuration. GAS's envelope is a coarse substitute |
| **Skills, MCP servers and plugins** | Scanned before load, plus discovery | GAS screens outside MCP tool definitions; nothing scans skills or plugins or inventories the machine |
| **Unified telemetry** | One schema across every supported agent | The GAS ledger plus a separate DefenseClaw audit for one fake client |
| **Enterprise operation** | Managed install, signed policy, tamper resistance, verify and repair | A per-box, per-user process the GAS launcher starts |

The GAS threat model names "steering the next call" as the gap per-call isolation cannot close. Multi-turn context,
result-backed chains, session correlation and intent-aware judging are DefenseClaw's controls for that gap,
and the side-scanner design turns them off. Section 7 turns most of them back on for agents without a connector.

### 9.2 What GAS does well, and where it lives in the joint design

The joint design keeps each of these GAS controls. The last column shows where each one is enforced.

| GAS control | What it gives | In the joint design |
|---|---|---|
| **Per-turn least-privilege envelopes.** Each user turn is classified into ReadOnly, ExecuteLocal or WriteCapable, with its own pinned AXIS policy and limits. Widening needs the approver | Least privilege that follows the task within a session (the Progent and Conseca idea) | **Kept, and applied per call** (with `tool_call` or `both`). DefenseClaw picks one of GAS's envelopes for each call, using the turn's request and the session's state; AXIS enforces it (section 6.5) |
| **Taint downgrade.** An outside or flagged tool result taints the session; from then on it runs at ExecuteLocal or narrower with no egress, unless the approver says otherwise | A deterministic way to enforce Meta's Rule of Two, not a detection | **Kept** (with `tool_call` or `both`). DefenseClaw's correlation sets the taint, and AXIS caps later calls at ExecuteLocal with no network (section 5.3) |
| **No network inside the sandbox.** Egress is done on the host: a parsed git push with a single-use grant bound to one ref | Exfiltration from inside the sandbox has no network path at all | **Kept.** With `tool_call` or `both`, untrusted calls get no network from AXIS; in every setting, pushes go through the GAS egress hop (section 5.3) |
| **Nothing outlives a call.** Every tool-uid process is killed after each call, and `LD_*`, `GCONV_PATH` and `BASH_ENV` never reach a tool | Stops a background process or preload planted by an untrusted test run from waiting for a later, more privileged call | **Kept** (with `tool_call` or `both`). Dev servers run as Service calls, listed and stopped on taint |
| **Filtered sync-back.** Only regular files return; `.git` hooks, `.envrc`, `.claude/`, `.mcp.json`, `.vscode/tasks.json` and similar are refused at any depth | Protects the host from workspace poisoning | **Kept,** together with DefenseClaw's review: work returns through `sandbox pull` as a verified git bundle, and files that run on the host are flagged, with undo |
| **The approver.** Widening and production pushes need another person; self-approval is refused | Separation of duties for high-risk steps | **Kept.** The profile routes high-risk widening, such as the AMD pack's force-push and history-rewrite rules, to the GAS approver |
| **The credential proxy.** A push presents a sealed handle that only the proxy unseals on the host | The secret never enters the sandbox | **Kept** for push and provider credentials |
| **One receipt per call, with selective revocation.** A broker on its own uid is the only writer of the ledger, and a lease can be revoked without ending the session | An audit record that is also the authority record | **Kept** for every call a GAS component handles (pushes, approvals), joined to DefenseClaw's record by `tool_use_id` |
| **Always on the only path.** If the GAS gateway is down, no tool runs | No "hook could not start" gap | **Kept for shell calls** (with `tool_call` or `both`): the exec shim runs nothing without a decision. Native file tools rely on the hook |

### 9.3 Real threats, and what stops them

Each row is a documented incident or attack technique. Configurations: GAS as documented in its production profile; the joint design with DefenseClaw 1.0.4, managed, and a native connector.

**Containment threats: why GAS's per-call isolation matters**

| # | Threat (real basis) | How GAS stops it | Joint design, `session` only | Joint design, `tool_call` or `both` |
|---|---|---|---|---|
| G1 | **A foothold planted by an allowed command waits for a later, more privileged call.** A repository's tests or a package's install hook start a background process (`nohup`, `setsid`, `&`), for example a poisoned `conftest.py`, or the s1ngularity Nx compromise (Aug 2025), which ran from a `postinstall` hook | **Caught.** Every tool-uid process is killed when the call ends, and `LD_*` / `BASH_ENV` never reach a tool | **Missed inside the session.** DefenseClaw sees only the agent's `pytest` or `npm test`, which is allowed, and the child lives for the session. The workspace review flags a changed `conftest.py` or `package.json` only when the work returns to the host | **Caught for shell calls.** The test run is an ExecuteLocal call: its processes are reaped when it ends and `LD_*` / `BASH_ENV` are removed |
| G2 | **Exfiltration to an allowed destination by a child process.** s1ngularity uploaded stolen secrets to a public GitHub repo using the victim's token; GitHub is usually on a developer's allowlist | **Caught.** No network inside the sandbox; only a parsed git push, bound to one grant and one ref, leaves through the host | **Missed when the destination is allowed.** A script a command spawned can reach the profile's hosts. DefenseClaw blocks the agent's own upload commands (`CMD-CURL-UPLOAD`) and flags exact secret values in outbound tool calls: a detection, not control of a child's traffic | **Caught when the spawning call has no network,** which is the default for a test or install-script run (ExecuteLocal). A WriteCapable call can still reach the profile's hosts |
| G3 | **The hook never starts.** The hook binary is missing, quarantined or has the wrong mode | **Not affected.** The GAS gateway's tool is the only tool | **The call runs,** inside the session sandbox. Documented in our fail-modes page; the guardian and `enterprise verify` report it, but neither blocks the call in the moment | **Caught for shell calls:** the shim runs no command without a verdict. Native file tools still depend on the hook |

GAS's per-call isolation stops these threats. The joint design keeps it and recommends `both`, which covers them
with the harness intact.

**Visibility threats: what the native connector adds**

| # | Threat (real basis) | With a native connector | Today's side-scan integration |
|---|---|---|---|
| D1 | **Identity: two people on one machine need different rules.** A contractor and an employee on a shared Linux build host | **Caught.** Policy follows the verified OS user and directory groups, so the same action can warn one person and block another on the same machine | **Not distinguished.** One caller and an asserted `AXIS_USER`; one rule set for the box |
| D2 | **Agent identity: attribute an action to one chat and one sub-agent.** A sub-agent a session spawned performs the risky step | **Caught.** Ids per agent install, chat and sub-agent, from verified facts | **Not available.** One caller, no sub-agent notion |
| D3 | **Multi-turn, intent-aware: an injected instruction in turn N steers a benign-looking command in turn N+1.** Each command alone is ordinary; the danger is that it does not match what the user asked | **Caught as designed.** The context tracker keeps the session's prompts, calls and results, and the judge reads the user's request from the same turn | **Blind.** Commands and prompts arrive on two routes with no turn boundary, so there is no intent to compare against; the judge is off (GAS's per-turn envelope is a coarse substitute) |
| D4 | **A malicious skill, MCP server or plugin is loaded.** MCPTox shows tool poisoning via metadata at 72.8% success; "When MCP Servers Attack" shows scanners miss many | **Scanned before load**, plus discovery of the agents, IDE plugins and MCP servers on the machine | **Not scanned.** GAS screens outside MCP servers it is given; nothing scans the agent's skills or plugins or inventories the machine |

For agents without a connector, section 7 closes D1 and D3.

**Summary**
- **D1 to D4 come from visibility.** The side-scan integration cannot see identity, turn boundaries, sub-agents or what is loaded; a native connector can.
- **G1 and G2 need containment.** AXIS per call provides it, and the joint design keeps it. Several DefenseClaw controls alert instead of blocking, so against an adaptive attacker the blocks and the containment carry the guarantees.
- **The joint design with `both` covers both tables,** and keeps the agent's harness.

### 9.4 Trust boundaries

| Boundary | With a native connector (DefenseClaw + AXIS) | Without a native connector (GAS + DefenseClaw) |
|---|---|---|
| Agent → policy engine | Admin-owned hook → relay → DefenseClaw gateway; per tool call, the exec shim asks too. Caller uid from the kernel | GAS gateway (runs as the person) → DefenseClaw gateway; caller uid from the kernel |
| Agent → host | AXIS: the session sandbox, each shell call, or both; work returns through `sandbox pull` | microVM + AXIS per call, sync-back filter |
| Agent → network | Per session: the egress proxy, per profile. Per call: none for ReadOnly and ExecuteLocal | None; host egress hop with approver |
| Agent → credentials | Allowed model credentials, bound to their endpoint | Sealed handle, credential proxy on the host |
| User → policy | Cannot change it: root-owned config, managed-hooks lock, signed bundles | The same for DefenseClaw; GAS config owned by the operator |

## 10. Failure modes and limits

| Failure | With a native connector (DefenseClaw + AXIS) | Without a native connector (GAS + DefenseClaw) |
|---|---|---|
| DefenseClaw gateway down | Hooks fail closed (managed default; an admin-set `open` is honoured); per tool call, the shim refuses shell calls | GAS refuses: no answer means refuse |
| Hook binary cannot start | Shell calls refused by the shim (`tool_call`, `both`); native file tools run (documented gap), and the guardian and `verify` report it | Not applicable |
| Relay or sandbox daemon broken | The hook fails closed | Not applicable |
| AXIS cannot start | The agent is refused when the profile requires AXIS | No tool runs |
| GAS gateway down | The agent cannot reach the model, because completions go through the GAS gateway; pushes and approvals delegated to GAS wait | No tool runs |
| An agent upgrade changes hook behaviour | DefenseClaw verifies a minimum version per connector; the shim does not depend on hook behaviour | GAS re-tests its launch flags (it already does) |
| Policy change mid-session | Live fields switch at once; the next call's envelope follows; an assignment change only tightens a running sandbox | DefenseClaw as on the left; GAS envelopes per turn |

**Limits**
- **Native file tools and WebFetch** are not per-call isolated; the hook judges them, and the session sandbox contains them with `session` or `both`.
- **MCP servers the agent starts** live for the session.

## 11. Developer experience

GAS today is used headless: `claude_job.sh` runs
`claude -p` with a prompt file and a 15-minute timeout, pins Claude Code 2.1.121, turns built-in tools off, and
prepares the task's Python environment in advance. Its quick starts are a SWE-bench issue and a gaia agent. It is
designed for governed jobs, not a developer working interactively all day.

### Getting started and daily use

| | With a native connector (DefenseClaw + AXIS) | GAS today, and agents without a connector |
|---|---|---|
| **Install** | MDM pushes the packages; policy arrives from Security Cloud Control. Nothing for the developer to set up | Per box: Node, Claude Code at a pinned version, AXIS, the router, DefenseClaw, the microVM artifacts, and an env script in every shell. An approver service for anything wider than ReadOnly |
| **Starting the agent** | `defenseclaw sandbox run claude` (or `codex` and others), or the agent as usual where AXIS is not required | Through the GAS launcher |
| **Agent version** | Whatever the developer has, above a minimum DefenseClaw has verified | Pinned (2.1.121); each upgrade re-tested against the launch flags |
| **Interactive use, IDE extensions** | Yes | Possible in principle; the documented path is headless `-p` jobs |
| **Project memory (`CLAUDE.md`), user settings, skills, plugins** | Kept. Skills, plugins and MCP servers are scanned before they load | Off |
| **The agent's own tools** | Native Read, Edit, Write, WebFetch, sub-agents and the agent's diff and approval UI | One `run` tool that takes a shell string; edits become `sed` or heredocs |
| **Developer's own MCP servers** | Allowed by policy after scanning | Only servers the operator registers in `GAS_MCP_SERVERS`; once tainted, only trusted ones |

### Common tasks

| Task | With a native connector (DefenseClaw + AXIS) | GAS today, and agents without a connector |
|---|---|---|
| **Add a dependency and run the tests** | `session`: works when the registry is on the profile's hosts. Per call: the test run has no network, so the install runs as its own WriteCapable call, or from a cache | No network in the sandbox; dependencies prepared in advance or from a mirror (to confirm with AMD) |
| **Read a web page or issue, then push a fix** | WebFetch checked before and after. Per call: the outside result narrows later calls until it is cleared; the push goes through the GAS egress hop | The outside result taints the session, which drops to ExecuteLocal with no egress; the push needs the approver |
| **Run a dev server and check it in the browser** | Keeps running: for the session with `session`, as a Service call per call | Every process is killed when its call ends |
| **See the agent's edits in the IDE** | After `sandbox pull` | When the lease is released (the default), or after each call if configured |
| **Push to git** | Through the GAS egress hop, with credentials from the GAS credential proxy; a force push or a production push waits for the GAS approver | Needs a WriteCapable turn; in production another person approves |
| **A command is refused** | The agent shows the rule, the reason and, per call, the envelope; an ask where the profile allows it | An AXIS denial looks like a failed command; a withheld result is replaced by a fixed notice |
| **Getting more permission** | An ask in the agent within the admin's limits; high-risk widening goes to the GAS approver | A held turn waits in the approver queue and runs ReadOnly until someone decides |

### How hard each case is to live with

| | With a native connector (DefenseClaw + AXIS) | GAS today, and agents without a connector |
|---|---|---|
| **For the developer** | Low with `session`; low to medium with per-call AXIS (network follows the call, about 20 ms per shell call) | High for interactive work: no native tools, no network, no long-running processes, delayed edits, an approval per push or taint |
| **For the admin** | Low to medium: MDM packages, policy and isolation per group in Security Cloud Control | High: a per-box stack, a pinned agent, an approver service, an operator-kept MCP list, a dependency mirror |
| **Likely workaround** | Low: the agent works as expected | High: running the agent outside the GAS gateway, or turning profiles down |

## 12. Alternatives considered

| Alternative | Why not |
|---|---|
| **Keep DefenseClaw as a side scanner for every agent (today)** | Disables the harness and loses identity, multi-turn, intent and admission (section 9.1) for agents that have a connector. Kept only for agents without one, and hardened (section 7) |
| **DefenseClaw's connector on the GAS run tool** (Claude Code with DefenseClaw's hooks, but still only GAS's `run` tool) | Makes GAS's broker and ledger the authority for every call, but keeps the harness disabled and needs DefenseClaw to read `mcp__axis__run`'s argument as a shell command. The joint design already gets GAS's egress hop, credential proxy and approver by delegation (section 5.3). Not proposed; possible if AMD must have a GAS receipt for every call |
| **DefenseClaw inline with no isolation** | No backstop when a decision is wrong; G1 and G2 stay open. The admin can require AXIS per group and agent to prevent this |
| **A fresh microVM per tool call** | A cold microVM per call costs about 460 ms (GAS's own measurement) and breaks stateful work. AXIS per call costs about 20 ms |
| **GAS for every agent, interactive work included** | The developer experience in section 11 makes routing around it likely |
| **DefenseClaw as GAS's inference-plane proxy** | Sees completions but not the agent's hooks, sub-agents or loaded assets; it duplicates what GAS's inference plane already does |

## 13. Answers to the GAS objections to the hook route

**"The Claude Code hook only logs; it is not a control."**
- That describes the GAS hook (`CLAUDE_HOOK=log`, a Node script that records DefenseClaw's opinion), not DefenseClaw's connector.
- DefenseClaw's Claude Code connector blocks before the tool runs and fails closed by default on a managed install when the DefenseClaw gateway cannot answer.
- On a managed machine it is installed through Claude Code managed settings with `allowManagedHooksOnly`, so user and project settings cannot remove or override it.

**"A killed, slow or missing hook lets the call through."**
- Partly true, and documented: if the hook program cannot start at all, Claude Code treats that as a non-blocking error.
- With per-call AXIS, the exec shim closes this for shell calls: it runs nothing without a verdict. The guardian and `enterprise verify` report a missing or modified hook, and AXIS contains the rest.
- GAS trusts the harness in the same way: its "the `run` tool is the only path" guarantee rests on Claude Code honouring `--tools ""`, `--disallowedTools` and the launch flags, which GAS's own evaluation shows changing across releases.

**"As a judge, DefenseClaw is the weaker engine (8 of 16)."**
- That measurement used DefenseClaw 0.8.10, in observe mode, with regex rules only and no LLM judge.
- Rules alone judge what a command looks like. The commands that matter most look ordinary on their own: the danger is that they do not fit what the user asked, or that they follow an injected instruction from an earlier result (threat D3). Only an LLM judge that reads the user's request and the session's history can see that, so **the joint design turns the LLM judge on** for every managed machine.
- The judge runs on a model the customer chooses: a local model on the deskside, so prompts and code stay on the machine, or Cisco AI Defense where the data policy allows.
- The rest of the 1.x engine runs with it: parsed-command proofs (CEL over the semantic parse, which the AMD pack already uses), the 26 chains and session correlation.
- We propose re-running the corpus jointly on DefenseClaw 1.0.4 in action mode, with the judge on.

**"It exists only for Claude Code."**
- DefenseClaw has a native connector for each agent in section 1, plus LLM-proxy and ACP routes.
- The GAS run tool is itself a per-harness integration: each harness needs its built-in tools off and its MCP pointed at the GAS gateway.

**"A synchronous hook adds about 70 ms."**
- 70 ms is negligible next to what every tool call already waits for: the model's turn. A coding agent's turn is prefill over a long context plus token generation, which takes seconds. GAS's own evaluation says its scripted one-second model turn "is still faster than a real model".
- In that same evaluation, with the one-second turn, a synchronous hook took a 10-call session from 11.76 s to 12.50 s. With a real model the share is smaller still.
- The 67 ms measured is the GAS Node hook: Node start-up, the DefenseClaw call and a send to Splunk. DefenseClaw's hook is a native binary.
- We propose measuring DefenseClaw's hook and the LLM judge on Strix Halo, next to AXIS's 20 ms and the model's own turn time.

## 14. Open questions

1. How does each agent's shell call reach the exec shim? Setting the agent's shell to the shim is preferred because it does not depend on hook behaviour; a hook that rewrites the command is the fallback. Which agents allow each?
2. Which commands count as "runs repository code" (tests, install scripts, builds) for the default ExecuteLocal envelope, and how is a misclassification reported?
3. How do jobs get dependencies with no network: a cache, a mirror, or prepared images?
4. What should the default isolation be for AMD's groups: `both` for everyone, or `session` for interactive developers and `both` for sensitive repositories?
5. Which GAS components should run on machines with native connectors (the egress hop, the approver, the credential proxy), and who operates them?

## Appendix A. What crosses the network boundary

```
╔═ Inside AMD ═════════════════════════════════════════════╗
║                                                          ║    ┌──────────────────────────────────┐
║ ┌─ Deskside machines ────────────┐   [1] status, bundles ║    │ Cisco Security Cloud Control     │
║ │ prompts, code, files, the      │───────────────────────────▶│ receives: status, receipts       │
║ │ DefenseClaw audit and the GAS  │                       ║    │ sends: signed bundles            │
║ │ ledger stay here               │                       ║    └──────────────────────────────────┘
║ │                                │                       ║
║ │ the LLM judge runs on          │                       ║    ┌──────────────────────────────────┐
║ │ Lemonade, on the machine       │   [2] inspected text  ║    │ Cisco AI Defense (optional)      │
║ │                                │───────────────────────────▶│ receives: text being inspected   │
║ │                                │                       ║    │ sends: the verdict               │
║ │                                │                       ║    └──────────────────────────────────┘
║ │                                │                       ║
║ │                                │                       ║    ┌──────────────────────────────────┐
║ │                                │   [4] prompt, via GAS ║    │ Frontier model API               │
║ │                                │───────────────────────────▶│ only when GAS's router           │
║ └────────────────────────────────┘                       ║    │ escalates a prompt               │
║                 │ [3]                                    ║    └──────────────────────────────────┘
║                 ▼                                        ║
║ ┌────────────────────────────────┐                       ║
║ │ Your SIEM and Splunk           │                       ║
║ │ telemetry, with your redaction │                       ║
║ └────────────────────────────────┘                       ║
╚══════════════════════════════════════════════════════════╝
```

| Flow | Leaves AMD's network | Comes in | Never included | Needed? |
|---|---|---|---|---|
| **[1] Sidecar and Security Cloud Control** | Device id, DefenseClaw version, health, the policy version and digest in force, enabled connectors, rollout results and error codes | Signed policy bundles, rollout instructions | Prompts, tool calls, file contents, code, audit events, telemetry | Only for central management |
| **[2] Cisco AI Defense** | The prompt or tool-call text being inspected | The verdict | Anything not being inspected | Optional: the LLM judge runs on Lemonade |
| **[3] Telemetry** | Nothing: it goes to AMD's own collector or Splunk, with AMD's redaction profile | | Nothing goes to Cisco | Recommended |
| **[4] Frontier model** | A prompt, only when GAS's semantic router escalates it | The model's answer | Prompts the router keeps local | GAS's existing flow, under AMD's control |

Not in any flow:
- Model traffic goes through the GAS gateway, as today. DefenseClaw does not proxy it.
- Managed machines do not check for updates, download content, or send usage data to Cisco.
- The DefenseClaw audit and the GAS ledger stay on the machine unless AMD exports them ([3]).

With [1], [2] and [4] turned off, the deskside runs fully air-gapped: DefenseClaw's rules and the LLM judge on
Lemonade, AXIS, and the local model.

**Firewall rules**

| From | To | Port | When |
|---|---|---|---|
| Managed machines | Cisco Security Cloud Control device API | 443 | Central management is used |
| Managed machines | Cisco AI Defense, regional endpoint | 443 | Cloud guardrails are used |
| Managed machines | AMD's OpenTelemetry collector or Splunk HEC | AMD's choice | Telemetry is exported |
| GAS gateway | The frontier model API | 443 | The router escalates prompts (GAS today) |

All outbound calls can go through AMD's HTTP proxy.

## Appendix B. How the sidecar reaches Security Cloud Control

```
┌────────────────────────────┐      ╔═ Managed machine ════════════════════════════════════════════╗
│ Cisco Security             │      ║                                                              ║
│ Cloud Control              │ pull ║  ┌─ Sidecar ──────────────┐     ┌─ Sidecar ───────────────┐  ║
│ policy per group,          │◀────────│ Courier                │     │ Executor                │  ║
│ signs bundles              │status║  │ no privileges,         │────▶│ root, talks to          │  ║
│                            │────────▶│ outbound only          │     │ nothing off the box     │  ║
└────────────────────────────┘      ║  └────────────────────────┘     └─────────────────────────┘  ║
                                    ║                                              │               ║
                                    ║                                              ▼               ║
                                    ║  ┌────────────────────────────────────────────────────────┐  ║
                                    ║  │ DefenseClaw CLI: checks the signature against          │  ║
                                    ║  │ the trust anchors, refuses older or foreign            │  ║
                                    ║  │ bundles, applies the change as one transaction         │  ║
                                    ║  └────────────────────────────────────────────────────────┘  ║
                                    ║                                                              ║
                                    ╚══════════════════════════════════════════════════════════════╝
```

- **Pull only.** The courier always connects out, at an interval Security Cloud Control sets. Security Cloud Control never connects into AMD's network.
- **Privilege split.** The courier, which talks to the network, has no privileges. The executor, which can change the configuration, talks to nothing off the machine, and changes it only through DefenseClaw's own CLI.
- **Signed for the tenant.** A bundle is applied only when its signature verifies against the trust anchors the MDM installed and it names AMD's tenant. An unsigned, altered, foreign or older bundle is refused, and the machine keeps the policy it has.
- **An authenticated, pinned connection.** TLS 1.3 only, with mutual TLS. The server must chain to the configured CA roots and match a pinned CA key. The device certificate carries an opaque device id, never the host name, a computer account or a user name, because it is sent in every handshake.
- **Through AMD's proxy.** The sidecar can connect through an HTTP CONNECT proxy.
- **Revocation.** When Security Cloud Control refuses a device (401 or 403), the sidecar reports it as revoked.
- **Offline.** A machine that cannot reach Security Cloud Control keeps enforcing its last policy and catches up when it reconnects.
- **Without Security Cloud Control.** The sidecar is optional. The MDM can deliver DefenseClaw's config directly, and the lifecycle applies it the same way.

## Appendix C. The security model in one page

| Threat | What happens |
|---|---|
| **An agent runs a dangerous command or leaks a secret** | The DefenseClaw gateway decides before it runs, AXIS limits what the call can touch, and the decision is recorded |
| **A malicious skill, MCP server or plugin** | Scanned before the agent can load it; refused or quarantined by policy |
| **A user tries to turn DefenseClaw off** | Users cannot stop the services or change the policy, and the guardian puts hooks back. With per-call AXIS, the exec shim refuses any shell call without a decision |
| **The DefenseClaw gateway is down** | Managed hooks fail closed, and the exec shim refuses shell calls |
| **Cisco AI Defense cannot be reached** | The local verdict, including the LLM judge on Lemonade, stands. Cloud-only checks are skipped and counted, so AMD can alert on them |
| **One person reads another person's data** | Each caller is identified by the kernel, and each person's sandboxes run as that person |
| **Someone pushes a fake policy** | Bundles must be signed for AMD's tenant and verify against the trust anchors; older bundles are refused |
| **Security Cloud Control or the network is compromised** | It can delay updates. It cannot apply a policy the anchors reject, and the courier has no privileges |
| **A credential leaks from config or logs** | Secrets live in an admin-only credential store, a key written into a managed config is refused, and push credentials stay behind the GAS credential proxy |
| **Sensitive data in telemetry** | A redaction profile on each destination decides what leaves the machine; telemetry goes only to destinations AMD configures |
| **A machine is offline** | It keeps enforcing its last policy and catches up when it reconnects |
