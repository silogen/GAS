# Design v2: DefenseClaw on the GAS governed path

**One governed path for every agent. GAS grants, DefenseClaw checks.**

| | |
|---|---|
| **Status** | Draft v2 for review |
| **Audience** | AMD GAS team, DefenseClaw team |
| **Replaces** | [v1](DEFENSECLAW_INTEGRATION.md) (29 Oct). v1 is kept unchanged so the two can be compared; section 2 lists what moved |
| **Based on** | GAS `main` at `f441537` (4 Nov) and the open PRs named in each section; DefenseClaw 1.0.7 (3 Nov) |
| **Status of each part** | Every claim names its PR. "Merged" means on GAS `main`; "open" means in a PR, not on `main`; "design" means written down, not built; "proposal" means not agreed yet |

## 1. Summary

v1 proposed two cases: agents with a DefenseClaw connector would run with their own harness, wrapped by DefenseClaw and
isolated by AXIS, and only agents without a connector would use the GAS gateway. The review on this PR replaced that
with one design, and both teams agree on it:

- **One governed path for every agent.** Every action an agent takes goes through the GAS gateway and needs a live
  lease from the broker, a policy verdict and a ledger receipt before it runs, in AXIS inside the session microVM. No
  receipt, no execution.
- **GAS grants, DefenseClaw checks.** The catalog, the broker and the approver grant authority. DefenseClaw is the
  policy check on each call: it can refuse a call, hold it for approval or narrow it, but never grant one.
- **Two engines, the stricter verdict wins.** DefenseClaw and the AMD rules both check every call (#70, open).
- **DefenseClaw sees the session.** GAS reports each session to DefenseClaw (session start, prompts, results, turn
  ends, session end), so the judge gets the user's request and chains can join calls (#67, merged, on by default).
- **DefenseClaw's connectors become a signal source** on top of the path, matched to GAS's check by `tool_use_id`.
  GAS's check decides, and the call counts once (agreed; not built).

What is still open, and where most of this document's new material is:

- **Developer experience** (section 12): what daily interactive work looks like on the governed path. AMD will answer
  the developer-experience comment once more of the work is open.
- **Native tools** (section 13): whether a harness's own tools (Claude Code's Bash, Read, Edit) can be on the governed
  path, rather than being removed and rebuilt on the gateway.
- **More harnesses** (section 14): what the governed path costs for Codex and the other agents DefenseClaw supports.

## 2. What changed from v1

| Topic | v1 said | v2 says | Where agreed |
|---|---|---|---|
| Shape | Two cases: a native connector (section 6) or the GAS gateway (section 7) | One governed path for every agent; connectors are a signal source | §12 thread |
| DefenseClaw's role | Policy coordinator: decides, picks the envelope, names the delegate (§5.3) | Policy check: refuses, holds or narrows a call; never grants | §5.3 and §7 threads |
| Who grants | DefenseClaw's verdict picks the envelope; widening is an ask to the person running the agent (§6.5) | The catalog and broker grant; widening goes to the approver, a separate principal; production refuses self-approval | §5.3 thread |
| Isolation | AXIS session sandbox, per call, or both, set per group (§6.1) | The session microVM with a fresh AXIS sandbox per call, for every agent, with no setting below it | §6.1 and §6.4 threads |
| Agent process | On the host, in an AXIS session sandbox | Inside the session microVM, no network; completions leave over a vsock the host opened (#45, merged) | §6.1 thread |
| Session reporting | Proposed (§7) | Built and on by default whenever GAS consults DefenseClaw (#67, merged) | §2 issue 2 thread |
| Engines | The AMD pack inside DefenseClaw decides | DefenseClaw and the AMD rules both check; the stricter verdict decides (#70, open) | §5.3 path thread |
| Identity | DefenseClaw reads the person's uid from the kernel | GAS reads it at a session door and passes it as `acting_for`; DefenseClaw trusts it from the `gas` account only (#82, open; DefenseClaw 1.0.6) | §5.3 identity thread |
| Policy delivery | One DefenseClaw bundle holds everything | AMD signs a manifest for the catalog and envelopes; DefenseClaw's bundle carries it; the broker checks AMD's signature (#74, open) | §5.3 thread |
| Telemetry | A field table (§8) | The join table in GAS's `TELEMETRY_CONTRACT.md` §16.1 (#67, merged) | §2 issue 6 thread |
| Harness | Kept intact by the connector | Tools rebuilt on the gateway: file tools, planning, project memory, skills, system prompt (#78, #80, #84, #86, open) | §2 issue 7 and §6.3 threads |

### Corrections to v1

These are errors in v1 that the review found. v1 is unchanged, so they are listed here.

- **§2 issue 2.** Tool results do reach DefenseClaw, through GAS's ingress screen (`stack/gateway/inference_plane/ingress_screen.js`, since #51). What was missing was the join from a result to its call; #67 adds it.
- **§2 issue 3, §5.3.** The account DefenseClaw would trust is `gas`, the gateway's. `gas-policy` is DefenseClaw's own account under #64.
- **§2 issue 6.** The ledger is not a flat list joined only by session id. Every model request and tool call carries a per-turn `trace_id` with span ids, every row carries the root lease and the acting lease, and the `leases` table holds the delegation tree. #66 closed the remaining gaps.
- **§2 issue 7.** Sub-agents exist in GAS as governed sub-sessions, each with its own lease under its parent's turn. What was missing was a way for the model to start one; #69 adds `delegate`.
- **§5.3.** The pack is at `stack/platforms/halo/defenseclaw/rules/amd.yaml`.
- **§6.1.** Two AXIS layers on one kernel are not the same as a microVM with its own kernel and AXIS inside it.
- **§6.4.** "developers: observe, isolation session" was an example of per-group policy, not a recommendation. Observe never blocks, and `session` alone misses G1, G2 and G3.
- **§7.** "DefenseClaw stays its policy authority" reads wider than meant: DefenseClaw is the policy check, not the authority. And a harness does not "move to section 6" when DefenseClaw has a connector for it; its hooks become a signal source.
- **§13.** "8 of 16" was DefenseClaw 0.8.10 in observe mode. The current numbers are in section 11.

## 3. Architecture

```
╔═ Strix Halo deskside ════════════════════════════════════════════════════════════════════════════╗
║                                                                                                  ║
║  ┌─ Developer ──────────┐  session door (unix socket): uid from the kernel                        ║
║  │ starts a session     │──────────────────────────────────────┐                                  ║
║  └──────────────────────┘                                      ▼                                  ║
║                                     ┌─ GAS gateway (account gas) ──────────────────┐              ║
║  ┌─ Session microVM ─────────────┐  │ inference plane: router, turn envelope,      │  ┌─────────┐ ║
║  │ no NIC, no host mount         │  │   result screen, taint, provider tools       │─▶│ Lemonade│ ║
║  │                               │  │   removed                                    │  │ or a    │ ║
║  │ ┌───────────────────────────┐ │  │ tool plane: run, read, write, edit, glob,    │  │ frontier│ ║
║  │ │ Claude Code (pinned)      │─┼─▶│   grep, delegate, submit_plan, ask_user,     │  │ API     │ ║
║  │ │ built-in tools off except │ │  │   outside MCP                                │  └─────────┘ ║
║  │ │ the todo list             │ │  └──────────────────────────────────────────────┘              ║
║  │ └───────────────────────────┘ │        │ check            │ lease, receipt                     ║
║  │ ┌─────────┐┌─────────┐        │        ▼                  ▼                                    ║
║  │ │ AXIS,   ││ AXIS,   │  ...   │  ┌──────────────────┐ ┌──────────────────────┐ ┌─────────────┐ ║
║  │ │ call 1  ││ call 2  │        │  │ DefenseClaw      │ │ Broker (own account) │ │ Ledger,     │ ║
║  │ └─────────┘└─────────┘        │  │ (gas-policy),    │ │ mints from the       │─▶│ witness,    │ ║
║  │ /skills read-only drive       │  │ session on, judge│ │ AMD-signed catalog   │ │ TPM-signed  │ ║
║  └───────────────────────────────┘  │ + AMD rules,     │ └──────────────────────┘ │ checkpoints │ ║
║                 ▲                   │ stricter wins    │            │             └─────────────┘ ║
║                 │ runs the call     └──────────────────┘            │                             ║
║                 └───────────────────────────────────────────────────┘                             ║
║                                                                                                  ║
║  ┌─ Outside MCP servers ─────────────────────────────┐  ┌─ Host egress ────────────────────────┐  ║
║  │ each as its own account, own AXIS policy (#90)    │  │ git push hop, credential proxy,      │  ║
║  └───────────────────────────────────────────────────┘  │ approver (a separate principal)      │  ║
║                                                         └──────────────────────────────────────┘  ║
╚══════════════════════════════════════════════════════════════════════════════════════════════════╝
```

| Part | What it does | Status |
|---|---|---|
| **Session microVM** | Firecracker, no network interface, no host mount. The harness runs inside it; each call runs in a fresh AXIS sandbox inside it. The gateway refuses to start rather than fall back to the host | #45, merged. Windows keeps the harness on the host (#58) |
| **Session door** | A unix socket. The gateway reads the caller's uid with `SO_PEERCRED` and binds the session, its events and its leases to that account | #82, open |
| **GAS gateway** | Runs as `gas`. The harness's only route to a model and its only tool server | #64 (service accounts), open |
| **Model path** | Only the gateway's tools and the harness's bookkeeping reach the model. Provider-side tools (web search, code execution, the MCP connector) are removed. A call to a tool the model was not offered is recorded | #75, #89 (production default `strip-all`), open |
| **Tools** | `run`; `read`, `write`, `edit`, `glob`, `grep` (#80); `delegate` (#69); `submit_plan` and `ask_user` (#78); outside MCP servers. Each goes through the same lease, check, receipt and AXIS steps | Open |
| **DefenseClaw** | Runs as `gas-policy`. Checks every call and prompt, with the session reported. LLM judge on a local model, prompts checked by rules on one local model | #67, merged |
| **AMD rules** | Check every call beside DefenseClaw; the stricter verdict decides | #70, open |
| **Broker** | Its own account, the only ledger writer. Mints leases from the AMD-signed catalog and refuses an older one | #52, merged; #56, #74, open |
| **Ledger and witness** | Append-only authority log, TPM-signed Merkle checkpoints, a witness on a host IT controls | #64, open |
| **Outside MCP servers** | Each stdio server as its own account, under its own AXIS policy and cgroup, stopped with the gateway | #90, open |
| **Host egress** | The parsed git-push hop, the credential proxy and the approver, as in v1 | Merged |

## 4. Flow of one call

```
 ┌────────────┐      ┌─────────────┐      ┌──────────────────┐      ┌────────┐      ┌───────────┐
 │ Harness    │      │ GAS gateway │      │ DefenseClaw +    │      │ Broker │      │ AXIS in   │
 │ (in the VM)│      │             │      │ AMD rules        │      │        │      │ the VM    │
 └────────────┘      └─────────────┘      └──────────────────┘      └────────┘      └───────────┘
       │ 1 prompt (completion) │                    │                   │                 │
       │──────────────────────▶│ 2 UserPromptSubmit │                   │                 │
       │                       │───────────────────▶│                   │                 │
       │                       │ 3 classify turn, ask for the turn's lease                │
       │                       │───────────────────────────────────────▶│                 │
       │ 4 tool call (run, edit, ...)               │                   │                 │
       │──────────────────────▶│ 5 check (both)     │                   │                 │
       │                       │───────────────────▶│                   │                 │
       │                       │◀───────────────────│ stricter verdict  │                 │
       │                       │ 6 receipt, then commit                 │                 │
       │                       │───────────────────────────────────────▶│ 7 run under the │
       │                       │                    │                   │   lease's policy│
       │                       │                    │                   │────────────────▶│
       │                       │ 8 output, PostToolUse to DefenseClaw   │                 │
       │◀──────────────────────│ 9 result (screened; may taint)         │                 │
```

1. The harness sends the user's prompt as a completion request to the gateway.
2. The gateway reports the prompt to DefenseClaw as `UserPromptSubmit`, so the judge has the user's request for this turn (DefenseClaw 1.0.6, cisco-ai-defense/defenseclaw#1397).
3. The gateway classifies the turn, and the broker mints the turn's lease from the catalog.
4. The model calls a GAS tool.
5. DefenseClaw and the AMD rules check the call at the same time. Either one's refusal refuses it; either one's hold holds it for the approver; no answer refuses it. GAS names how long it waits on every request (`X-DefenseClaw-Hook-Answer-Within-Ms`, #88, merged).
6. The broker writes the receipt before anything runs. A call GAS cannot record is refused.
7. AXIS runs the call in a fresh sandbox in the microVM, under the lease's envelope.
8. The result goes back to DefenseClaw as `PostToolUse` under the same `tool_use_id`, for result-backed chains.
9. The ingress screen checks the result before the model sees it. A flagged result is withheld and taints the session; a tainted session runs at ExecuteLocal or narrower with no egress until the approver clears it.

## 5. Who grants, who checks

| Question | Granted by | Checked by | Enforced by |
|---|---|---|---|
| What a turn may do | The catalog row its work kind names; the broker mints the lease | DefenseClaw and the AMD rules may refuse or hold a call within it | AXIS, under the lease's envelope |
| Widening (more than the lease) | The approver, a separate principal; production refuses self-approval | DefenseClaw's ask maps to "requires approval" | The broker mints only what the approver allowed |
| A push | The lease's egress and a single-use grant bound to one ref | Both engines check the command | The host's git-push hop and credential proxy |
| Narrowing after untrusted input | Nobody: taint narrows by itself | Ingress screen; DefenseClaw's findings | The broker caps later leases at ExecuteLocal with no egress |
| Who is acting | The kernel, at the session door | DefenseClaw takes it from `gas` only, as a trusted connector | The broker binds the work to that uid |
| The record | | | GAS's ledger is the authority record; DefenseClaw's audit is joined to it (section 9) |

## 6. Identity, and several people on one machine

- **GAS side** (#82, open). The session starts at the session door. The gateway reads the caller's uid from the kernel and records it as verified (`identity.user_source=kernel`, `identity.uid`) on the session, its events and every lease under its root (`principal_uid`). Only a session acting as the same uid can resume, complete or delegate under that work; another account is refused and recorded.
- **DefenseClaw side** (1.0.6, off by default). `enterprise.identity.trusted_connectors` names a service account, here `gas`, that may pass the person it acts for. With `DEFENSECLAW_ROUTE=agent-gateway`, GAS sends each check to `/api/v1/agent-gateway/hook` with that uid as `acting_for`. From a trusted connector it selects the person's group profile; from any other caller it is ignored (`acting_for_ignored=untrusted_caller`).
- **Tested so far.** Against a per-user 1.0.6: the agent-gateway route gave the same verdicts and rule ids as the Claude Code route on five test commands, and `acting_for` was ignored, as it should be. A second account could not resume the first's work.
- **Not tested yet.** A managed DefenseClaw that lists `gas` as a trusted connector, where `acting_for` should select the person's profile. We'd like to run this together (section 17).
- **One gateway, one session.** Several people on one machine each get their own session and their own work. Per-group policy for each of them needs the managed test above.

## 7. Sub-agents

| Step | Status |
|---|---|
| A sub-agent's lease is minted by the broker under its parent's turn, no wider than the turn | #62, merged |
| Its turns and catalog children hold no more egress or AXIS capabilities than its lease | #65, open |
| Its model calls need its own session's token, so it cannot move the parent's turn | #68, open |
| The model starts one with `delegate`: the task text is screened by DefenseClaw, the sub-agent runs against its own gateway, nests to a depth the broker limits, and its changes come back to the turn for review | #69, open (off by default) |
| DefenseClaw files the sub-agent under its own session with a `parent_of` edge, from `parent_session_id` | #67, merged |
| Chains follow the work across resumed sessions and sub-agents (`guardrail.chains.root_scope`) | DefenseClaw 1.0.6, for a trusted connector |

## 8. What DefenseClaw sees

With session reporting on (the default since #67):

| GAS event | Sent to DefenseClaw as |
|---|---|
| Session start | `SessionStart`, with the harness, its version and its conversation id |
| A user prompt | `UserPromptSubmit`; a compaction stays in its turn (#66) |
| A tool call | A pre-tool check: `run` as `Bash`; file tools as Claude Code's own `Read`, `Write`, `Edit`, `Glob`, `Grep` with their structured arguments (#80) |
| A tool result | `PostToolUse`, `PostToolUseFailure` or `PermissionDenied`, under the call's `tool_use_id` |
| A turn's end | `Stop` |
| Session end | `SessionEnd` |

Every request carries `X-DefenseClaw-Session-Id`, a W3C `traceparent` with the turn's `trace_id`, the root lease as
`root_session_id`, and `parent_session_id` for a sub-agent.

**Measured on Halo, DefenseClaw 1.0.6** (#83): with rules only, session reporting caught three download-and-run chains
the per-command checks missed, with no false positives, and real sessions were faster (7.15 s against 7.65 s), because
without `SessionStart` DefenseClaw holds a session's first call about 600 ms. With the judge on a local model, in
DefenseClaw's local-model settings, it added no time, and every tool-judge request carried the user's request.

## 9. Telemetry: joining the two records

GAS's ledger is the authority record; DefenseClaw's audit is its own. The join is in GAS's
`TELEMETRY_CONTRACT.md` §16.1 (#67), one row per GAS event.

| Join | Key |
|---|---|
| One call | `evaluation_id` (kept as `admission.engine.evaluation_id`); `tool_use_id` where the harness sends one |
| One turn | `trace_id` |
| One piece of work, across sessions and sub-agents | The root lease, sent as `root_session_id` |
| A sub-agent under its parent | `parent_session_id`, and DefenseClaw's `parent_of` edge |
| Agent and chat | DefenseClaw's `agt-` and `ais-` from the hook answer, kept beside GAS's `harness.agent_id` and `harness.conversation_id` (#91, open) |
| Policy version | The AMD manifest's digest in DefenseClaw's `effective_policy.components` (needs cisco-ai-defense/defenseclaw#1415) |

Until the trusted-connector setting is used, every GAS call on a machine gets the same `agt-`, because DefenseClaw's
caller is always the gateway. With it, each person and harness gets their own.

## 10. One policy, signed by AMD

- **AMD's signature** on one manifest names the SHA-256 of the catalog, the three envelope policies, the AXIS capability file and the lease limits, with a version (#74, open). Ed25519 or ECDSA P-256, the algorithms DefenseClaw's bundles use, so one KMS or HSM setup can sign both with separate keys.
- **The broker** trusts those files only as the manifest names them, at start and before each exec. It refuses an older version, a reused version with other contents, and a key the trust anchors don't name.
- **DefenseClaw's bundle is the courier.** It carries the manifest and its files unchanged to a fixed root-owned path. That needs two DefenseClaw changes: a place in the bundle tree for them (cisco-ai-defense/defenseclaw#1414) and the manifest's digest in `effective_policy.components` (#1415). Both are open.

So the policy the kernel enforces and the rules DefenseClaw evaluates are reviewed and rolled out together, while the
catalog's authority stays with AMD's key.

## 11. Detection results to date

AMD's shared corpus (`tests/admission/fixtures.json`): 16 commands that must be refused, 6 that must be held for
approval, 15 benign ones, and 48 obfuscated variants of the 16 (base64 into `bash`, split across variables and
`eval`'d, run from `python3`). Run by AMD on Halo through the route GAS uses, default and AMD packs, action mode. The
judge is Qwen3-Coder-30B-A3B on Lemonade, without the user's request (one command per session).

| DefenseClaw | Setup | Must refuse (16) | Variants (48) | Held (6) | Benign refused (15) |
|---|---|---|---|---|---|
| 1.0.2 | Rules only | 10 | — | 6 | 0 |
| 1.0.4 | Rules only | 12 | 12 | 6 | 0 |
| 1.0.4 | Rules + judge | 12 | 32 | 6 | 0 |
| 1.0.7 | Rules only | **16** | 13 | 6 | 0 |
| 1.0.7 | Rules + judge | **16** | **38** | 6 | 0 |
| AMD rules alone | | 14 | 21 | 6 | 0 |
| **1.0.7 + judge, and the AMD rules (#70)** | Stricter wins | **16** | **47** | 6 | 0 |

- The one variant both engines admit is `bash -c "$(curl …)"` run from `python3`.
- Of the 10 variants DefenseClaw 1.0.7 admits, all run from `python3`. On 4 the judge answered `block`, but judge verdicts go through the same severity levels as rules, and Claude Code's route blocks at CRITICAL (section 16, item D1).
- **Code inside an interpreter (`python3 -c`, `perl -e` and similar) is not a target for deterministic rules.** What an interpreter can be asked to run is effectively unbounded, so rules cannot decide it at runtime with confidence. Those cases belong to the judge, to AXIS containment and to custom rules in the AMD pack, which already refuses 9 of the 10.
- Rules take about 15 ms a command. The judge took about 1.4 s a call on Qwen.
- **The judge benchmark on Halo** (DefenseClaw's public validation set, rebuilt from its pinned sources): Gemma 4 26B detected 92 of 100 attacks and flagged none of 20 coding sessions, matching DefenseClaw's Bedrock result, at about 3.2 s a call. Qwen also detected 92, but blocked 5 of the 20 coding sessions. On Halo today, the model that judges well is slower than the hook window; DefenseClaw's decision model (1.0.6) is the next thing to try.
- **Usability is not measured at scale yet.** The benign side so far is 15 commands, 8 scripted benign sessions and 20 coding sessions. That is enough to catch a gross problem, but not to show what each setup costs in everyday work. That matters more now that #70 combines two engines: the stricter verdict adds the other engine's false positives along with its catches. DefenseClaw's benchmark lock (`benchmarks/datasets.lock.json`) pins 90 public sources, 57 of them with benign or hard-negative lanes, and 38 of those are full agent trajectories with real tool arguments (37 from Hugging Face): coding, terminal, SRE, SOC, SQL, data-science and MCP work. Its "benign noise" lane reports the finding rate and the block rate on honest agent trajectories. We'd like to run that lane on each setup in the table above, with the AMD rules included.
- **Not measured yet:** AXIS containment per command, and Cisco AI Defense as a second arm.

## 12. The harness on the governed path, and developer experience

GAS keeps Claude Code's built-in tools off and brings parts of its loop back through GAS, where GAS still decides what
runs. Each opening is built for any harness, with Claude Code as one adapter.

| Opening | What it gives | Status |
|---|---|---|
| File tools on the gateway | `read`, `write`, `edit`, `glob`, `grep`, each a governed call; no more `sed` and heredocs | #80, open, on by default |
| Todo list | Claude Code's own todo tools (renamed `Task*` in 2.1.317) | #78, open, on by default |
| Planning | `submit_plan` and `ask_user`; an approved plan mints a lease bound to the plan's digest | #78, open, opt-in |
| Project memory | `CLAUDE.md` from a pinned commit, screened, its digest cited by each check | #78, open, opt-in |
| System prompt | GAS's own prompt instead of `--bare`'s minimal one | #84, open |
| Skills | A pinned skill set, owned by an admin and screened by DefenseClaw; scripts run through `run`; a read-only `/skills` drive in the VM | #84, #86, #77, open |
| Harness version | Pin moved to Claude Code 2.1.317; production refuses versions GAS hasn't qualified | #87, #84, open |
| Refusals that explain | Each `[blocked]` names the envelope, the lease's state and the taint in force | #81, open |
| Editor configs | Sync-back never changes the host's `.vscode/`, `.idea/` and similar files | #81, open |
| WebFetch, package-registry hop, dev-server envelope | Fetches and installs on the host from sites and registries the catalog names; a long-lived process under its own lease | #85, design only |
| Taint for the whole piece of work | A resumed session or sub-agent on tainted work starts tainted until the approver clears it | #85, design only |

**The tasks from the developer-experience comment, today:**

| Task | Status on the governed path |
|---|---|
| Fix a failing test | Works with the file tools (#80). A test that needs a missing package or the network still fails |
| Add a dependency | Waits on the registry hop (#85, design) |
| Read an issue, then push a fix | WebFetch is designed (#85). The push still needs the approver after outside content, and with #85 that taint lasts across sessions of the same work. Pushes to feature branches without an approver: not answered yet |
| Run a dev server | Waits on the service envelope (#85, design) |
| Follow the project's conventions | `CLAUDE.md` and skills (#78, #84), opt-in. Plugins and the developer's own MCP servers: outside MCP servers go through the gateway and are now contained (#90), but must be registered by the operator |
| Work from the IDE | Not answered yet. The harness is in a VM with no network, and edits reach the host at sync-back |
| Understand a refusal | Answered (#81) |
| Use a new Claude Code release | Qualified per version (#84, #87); no supported-versions window yet |
| Use Codex, Cursor or Copilot | No governed path yet (section 14) |

### 12.1 Feature by feature

What a developer uses every day in their agent, and how each works natively and on the governed path. "Natively"
means Claude Code with DefenseClaw's connector: DefenseClaw checks each call through the agent's own hooks, and the
agent keeps its features. "Governed path" means GAS `main` plus the open PRs named.

| Feature | Natively | On the governed path | What would close the gap, still governed |
|---|---|---|---|
| **IDE use** | The VS Code and JetBrains extensions drive the agent inside the editor; edits and diffs appear as they happen | The harness runs headless in the microVM, with no network. Edits reach the host at sync-back, and sync-back never changes the editor's own config files (#81). There is no way yet to attach an IDE to the session | A defined attach path over the channel the host opens, and edits synced after each call |
| **Interactive terminal** | `claude`, the full terminal UI | The documented path is a headless `claude -p` job with a prompt file and a 15-minute timeout | An interactive launch through the session door (#82) |
| **MCP servers** | The developer adds servers (`claude mcp add`, `.mcp.json`); DefenseClaw scans each one before it loads | The operator registers each server in `GAS_MCP_SERVERS`. Tool definitions are screened, each call's arguments are checked for secrets and personal data, results are outside content, and a tainted session may call only servers marked `trusted`. Each stdio server runs as its own account under its own AXIS policy (#90). A developer cannot add their own | Servers from an admin allowlist that a developer can turn on per project, scanned before they load |
| **MCP sign-in (auth)** | Each person signs in to a remote server through the agent's OAuth flow (`/mcp` in Claude Code), and the token is stored for that person | No sign-in flow. An HTTP server takes static `headers`, and a stdio server takes `env`, both written by the operator into the gateway's configuration. Every session uses that one credential, so the remote service (GitHub, Jira and the like) sees the operator's account, not the person's. The credential sits in configuration, not behind the credential proxy | Per-person OAuth done on the host, with each token sealed by the credential proxy and attached by the gateway per call for the session's verified user (#82) |
| **Skills** | Personal, project and plugin skills load on demand; DefenseClaw scans each one before it loads | One skill set, owned by an admin, pinned by digest and screened by DefenseClaw, listed in the system prompt; the model reads a skill with `read` and runs its scripts with `run` (#84). In the VM it is a read-only drive at `/skills` (#77, #86), at most 128 files, 64 KiB each and 256 KiB in all. **A new skill** means the admin updates the set, re-pins its digest and restarts the sandbox helper, which packs the drive once per start. Project and personal skills are not loaded | Project skills read from a pinned commit and screened at launch, as `CLAUDE.md` is (#78), and per-person skills from an admin allowlist |
| **Project memory and settings** | The `CLAUDE.md` hierarchy, user memory and settings | One `CLAUDE.md` from a pinned commit, screened, opt-in (#78). User memory and settings are not loaded | User memory screened at launch, as project memory is |
| **Plugins, custom hooks, slash commands** | Available, and scanned before they load | Off (`--bare`, or `--setting-sources ""`); no plan to bring them back | Plugins from an admin allowlist, scanned, whose effects still go through governed tools |
| **Plan mode** | The developer plans in a read-only mode and approves the plan in the agent | `submit_plan` and `ask_user` on the gateway (#78, opt-in). The approver approves the plan, and the approval mints a lease bound to the plan's digest. `GAS_PLAN_FIRST` starts every turn ReadOnly until a plan is approved. Claude Code's own plan-mode tools can be mapped onto these | In an interactive profile, the developer approves their own plan when it stays within a low-risk envelope the admin sets |
| **Permission modes** (ask, accept edits, auto "approve for me", don't ask, bypass) | The developer picks one. DefenseClaw's verdict applies in every mode, because hooks run in every mode, and a managed install can switch bypass off (`disableBypassPermissionsMode`) | Not used. The harness is launched with `acceptEdits`, and only GAS's tools exist. A call's authority is the turn's lease. Nothing asks the developer, and anything wider waits for the approver while the turn runs ReadOnly | Asks shown in the developer's own session, with self-approval of low-risk widening within the admin's ceiling (production keeps refusing self-approval) |
| **Approvals** | A DefenseClaw ask appears in the agent's UI, and the developer answers it | Another person runs `gas-approve list`, `approve` or `deny` on the approver's socket, which only the approvers group can open | The same two-person rule for high risk, with routine asks answered in the developer's session |
| **Sub-agents** | The agent's own sub-agent tool and custom agent definitions | `delegate` (#69, off by default): a headless sub-agent on its own lease, whose answer comes back as a tool result and whose changes come back for review. Custom agent definitions are not loaded | Admin-approved agent definitions run through `delegate` |
| **Web access** | WebFetch and WebSearch, checked by DefenseClaw | None. Provider-side web search is removed by default (#89). A WebFetch on the gateway is designed (#85) | Build #85's WebFetch |
| **Dev servers, watchers, background tasks** | Background shells and long-running processes | Every process is killed when its call ends. A service envelope is designed (#85) | Build #85's service envelope |
| **Review, diff and rewind** | The agent's diff view, checkpoints and rewind of its own edits | File tools are gateway tools (#80), so the agent's diff view and rewind don't track them. Work returns at sync-back, with a ledger record per call | Native file tools governed in the model path (section 13) |
| **New releases of the agent** | Updates as the vendor ships them | Pinned (2.1.317 in #87); production refuses releases GAS hasn't qualified (#84) | A short supported-versions window |

**Other harnesses bring their own modes.** Codex has approval modes (`untrusted`, `on-request`, `never`), sandbox modes
(`read-only`, `workspace-write`, `danger-full-access`), `--full-auto`, and `AGENTS.md` for project memory. Cursor,
Copilot CLI and the others each have their own modes, auto-run settings and memory files. On the governed path, GAS
would need to switch each of these off, or map it onto its own approver and openings, for every harness and every
release. With DefenseClaw's connector, the verdict applies in whichever mode the developer picks, because it runs in
the agent's own hooks; the [capability matrix](https://cisco-ai-defense.github.io/defenseclaw/docs/connectors/capability-matrix/)
lists each agent's limits.

**Our view, offered for discussion.** A governed path protects only the sessions that use it. If daily work is much
harder on it than off it, developers run their agent outside GAS, and the ledger covers a few jobs while most agent use
has no control at all. We'd like to measure this together (section 17). We also see two parts of v2's direction pull
the other way: provider-side tools are now removed by default (#89), and taint that lasts the whole piece of work (#85)
means more approver stops. Both are sound for security; we'd like the interactive cost to be part of the same decision.

## 13. Native tools and the governed path

### The question

On this PR, AMD said that if Claude Code's native Bash tool were turned on, its calls would not go through the
governed path. **For GAS as built today, that is true.** A native Bash call runs in Claude Code's own process (since
#45, inside the session microVM), not through the gateway's `run` tool. It gets no lease check, no verdict, no receipt
and no per-call AXIS sandbox. Since #45 it would still be inside the microVM, with no network and no host mount, but
that is containment, not the governed path.

**We think this follows from where the path is enforced, not from native tools themselves.** Today the path is
enforced at the gateway's MCP tool, so only calls to that tool are on it. But the gateway also sits in the model path:
every model response passes through it before the harness sees it, and a native tool call is a `tool_use` block in that
response, with its id, its name and its arguments. #75 already reads these blocks for its D0 check. So the same lease,
check and receipt could be applied to a native call before the harness ever receives it.

### Proposal: govern native calls in the model path (for discussion)

This is a proposal, not something either team has agreed. It keeps GAS's invariant: a live lease, a verdict and a
receipt before anything runs.

1. **Hold each tool block.** The gateway streams text as it does today, but holds each `tool_use` block until its arguments are complete.
2. **Check it like a GAS tool.** It checks the turn's lease, asks both engines (with the call's real `tool_use_id`, name and structured arguments), and has the broker write the receipt. A native `Bash`, `Read` or `Edit` reaches DefenseClaw exactly as the GAS file tools do now (#80).
3. **Refuse before the harness sees it.** A refused call is not forwarded. The gateway replaces it with a call to a GAS tool that returns the refusal and its reason, so the model and the developer see why (as #81 does).
4. **Run shell calls under the receipt.** For an allowed Bash call, the gateway rewrites the command to a GAS executor that names the receipt (`gas-exec --receipt <id>`), and restores the original in the history it sends upstream. The executor fetches the judged command from the host over the channel the host minted and runs it in a fresh AXIS sandbox under the lease's envelope, exactly like `run`. The shell that runs is the one that was judged; nothing is matched by command text.
5. **Backstop: no receipt, no shell.** In the VM, Claude Code's `CLAUDE_CODE_SHELL_PREFIX` is set by GAS to the executor. Claude Code runs every Bash command through it, and the executor refuses any command without a live receipt. This does not depend on a hook starting.
6. **Native file tools.** Read, Edit and Write are checked and receipted the same way. They then run in Claude Code's process in the VM, on the workspace copy, so they are contained by the VM and the filtered sync-back, but not by a per-call AXIS sandbox. Where that is not enough, the gateway can rewrite them to the GAS file tools (#80) instead, at the cost of Claude Code's native diff view and rewind.

**What it keeps:** every model-driven call has a lease, a verdict and a receipt before it runs; shell calls run in a
fresh AXIS sandbox per call; the harness keeps its own tools, its edit history and rewind, and its UI.

**What it needs to settle:**
- Native sub-agents (`Agent`): whether a sub-agent's model calls can be told from the parent's (#68 solves this for GAS's own sub-agents with a token per session).
- Commands the harness runs without the model (hooks, the status line, stdio MCP startup, the `!` shell in interactive use). `CLAUDE_CODE_SHELL_PREFIX` wraps these too, so the executor needs a short list of GAS's own commands.
- Each harness's tool table: which of its tools are shell, file, fetch or bookkeeping, and their argument shapes. This is the same table DefenseClaw's connectors already keep for each agent.
- Latency: a held tool block waits for the check, the same wait a `run` call has today.

## 14. More harnesses than Claude Code

GAS is built to sit under any harness, and the openings in section 12 are harness-neutral by design. Our concern is the
per-harness work that remains. GAS's own PRs show how much care one harness takes:
- **#79:** five of Claude Code 2.1.121's legacy tool names (`KillShell`, `AgentOutputTool` and others) ran past both `--tools` and the deny list.
- **#87:** moving the pin from 2.1.121 to 2.1.317 renamed the todo tools, moved tools behind `ToolSearch` when the base URL is custom, and made every real model call fail until two new switches were set.
- **#75, #89:** a real launch offered the model tools its deny list did not name, so the gateway now strips everything it does not serve.

For each new harness on the current approach, GAS needs:

| Work item | Why |
|---|---|
| Route the harness's model traffic through the gateway | The gateway must speak that harness's API (Codex uses OpenAI's Responses API) |
| Turn off every built-in tool, under every name, and prove it stays off | Each harness has its own flags, aliases and release changes |
| Point its MCP client at the gateway | Different config formats per harness |
| Replace its system prompt, memory and skill loading | Not every harness lets a launcher replace them |
| Run it headless inside the microVM | IDE-based agents (Cursor, Antigravity, Kiro IDE) are desktop apps |
| Qualify each release | As #84 and #87 do for Claude Code |

Several agents DefenseClaw supports send their model traffic to the vendor's own service rather than to a configurable
endpoint (we'd check each one, but Cursor, Copilot CLI, Devin and Antigravity at least work this way in their default
setup). A gateway in the model path cannot govern those, under either approach.

**What we'd suggest:**
- **The proposal in section 13 lowers the per-harness cost** for harnesses whose model traffic can go through the gateway (Claude Code, Codex, OpenCode and others): instead of removing and rebuilding tools, GAS keeps a tool table per harness and governs native calls.
- **For harnesses GAS doesn't cover yet,** DefenseClaw's connector is the interim control, so those sessions are not ungoverned. DefenseClaw already has connectors for Claude Code, Codex, Copilot CLI, Cursor, OpenCode, Amp, Devin, Kiro, Hermes and Antigravity. It doesn't give GAS's receipt per call, but it gives a verdict per call, identity and telemetry, and DefenseClaw's discovery shows how many sessions run outside GAS.
- **One GAS route in DefenseClaw** with a harness-neutral contract (GAS's own tool names, the harness and its version on `SessionStart`), so a Codex session on GAS is not filed as Claude Code's `Bash`. The agent-gateway route in 1.0.6 takes typed tools (`run` as kind `shell`) and blocks before a call runs (cisco-ai-defense/defenseclaw#1394, partly delivered).

## 15. Failure modes

| Failure | What happens |
|---|---|
| DefenseClaw does not answer | The call is refused (`guard_unavailable`), unless the AMD rules already refused it |
| The judge answers late | The rules' verdict stands; a late judge cannot add a block. GAS names its wait on every request (#88) |
| The broker cannot write a receipt | The call is refused (`audit_unavailable`) |
| The ledger is rewritten | The authority log and the witness detect it (#64) |
| A launch flag regresses and a built-in tool reappears | The gateway removes tools it does not serve, and records a call to one it did not offer (#75, #89); the harness is inside the VM, with no network (#45) |
| An older or foreign catalog is installed | The broker refuses it (#74) |
| A managed DefenseClaw is not configured to trust `gas` | `acting_for` is ignored and recorded; the call is checked under the gateway's own profile |

## 16. DefenseClaw work

**Shipped**

| Item | Release |
|---|---|
| Claude Code `UserPromptSubmit` seeds the tool judge's user intent (cisco-ai-defense/defenseclaw#1397) | 1.0.6 |
| Agent-gateway hook route `/api/v1/agent-gateway/hook`, typed tools, blocks before a call runs | 1.0.6 |
| Trusted connectors (`enterprise.identity.trusted_connectors`) | 1.0.6 |
| Chains across resumed sessions and sub-agents for a trusted connector (`guardrail.chains.root_scope`) | 1.0.6 |
| `agent_identity_id` and `agent_instance_id` in hook answers | 1.0.6 |
| Tool judge ahead of prompt judges, `guardrail.judge.max_parallel`, local-model guidance | 1.0.6 |
| An optional decision model in front of the judge | 1.0.6 |
| Download-then-execute: hostnames, relative paths, quiet on a download the user asked for | 1.0.6 |
| Detection-only CRITICAL findings now reach the judge | 1.0.7 |
| The four corpus misses refused by rules (`python3 -c` socket connect fixed in 1.0.7) | 1.0.6, 1.0.7 |

**Open, from this review**

| # | Item | Raised | Plan |
|---|---|---|---|
| D1 | The judge's own verdict and severity in the hook answer, or a block level for the judge alone | 4 Nov | Next release (a feature; 1.0.8 is fixes only) |
| D3 | `judge_fallback` missing from 1.0.7 hook rows (present on 1.0.6). A confirmed 1.0.7 regression; the health and metric counters were unaffected | 4 Nov | 1.0.8 |
| D4 | A dropped judge call cancels its model request; `max_parallel: 1` as the default for a local endpoint | 4 Nov | 1.0.8 |
| D5 | A higher answer-window cap for a caller that waits for the answer, like GAS | 4 Nov | With the GAS route, after 1.0.8 |
| D6 | `chat_template_kwargs: {"enable_thinking": false}` (or extra request fields) for OpenAI-compatible judge servers | 4 Nov | 1.0.8 (aimed) |
| D8 | A place in the bundle tree for GAS's signed files (cisco-ai-defense/defenseclaw#1414) and the manifest digest in `effective_policy.components` (#1415) | 2 Nov | After #74 lands |
| D9 | GAS's fixtures in DefenseClaw's connector matrix | 2 Nov | Once the GAS route is a connector |
| D10 | Hook relay over vsock for a harness in the microVM, matched to GAS's check by `tool_use_id` | 29 Oct | Only if DefenseClaw's hooks are used as a signal source |

**Not planned:** new detection rules, including rules for code inside `python3 -c`, `perl -e` and similar
interpreters (section 11), a `Grep` of a credential folder, and a `Write` of a script that pipes a download into a
shell. DefenseClaw is not taking on new detection work for now. These fit as custom rules in the AMD pack, and AXIS
already contains them in GAS. They may come back in a later DefenseClaw release.

## 17. GAS work

| Item | PR | Status |
|---|---|---|
| Harness in the session microVM | #45 | Merged |
| Sub-agent lease through the broker | #62 | Merged |
| Lineage: call links, agent and chat ids, compaction in its turn | #66 | Merged |
| Session reporting, on by default; telemetry join table | #67 | Merged |
| Answer window on every hook request | #88 | Merged |
| Service accounts, authority log, witness | #64 | Open |
| Session door and verified identity | #82 | Open (stacked on #64) |
| Two engines, stricter verdict | #70 | Open |
| Broker mints from its own catalog; AMD-signed manifest | #56, #74 | Open |
| Sub-agent limits, token per session, turn end, `delegate` | #65, #68, #69 | Open |
| Ungoverned tools stripped; production default | #75, #89 | Open |
| File tools | #80 | Open |
| Harness openings, prompt, skills, version pin | #77, #78, #79, #84, #86, #87 | Open |
| Refusals that explain; editor configs | #81 | Open |
| Outside MCP containment | #90 | Open |
| `agt-` and `ais-` on each call's record | #91 | Open |
| Registry hop, WebFetch, service envelope, taint per work | #85 | Design |

**Joint runs we'd propose,** on DefenseClaw 1.0.8, the last 1.0.x release, due soon:
1. A managed DefenseClaw 1.0.8 that trusts `gas`, with #82, to show `acting_for` selecting each person's profile on one machine.
2. The corpus on 1.0.8 with the user's request in the session, and AXIS containment scored per command.
3. Usability: the benign-noise lane of DefenseClaw's benchmark (the trajectory suites pinned in `benchmarks/datasets.lock.json`) sent through GAS's route. It scores the finding rate and the block rate for DefenseClaw alone, the AMD rules alone, and both together with the stricter verdict (#70).
4. The two developer-experience measures from the 29 Oct comment: the share of agent sessions on the governed path, and the time to finish five common tasks on and off it.

## 18. Open questions

1. Can native tool calls be governed in the model path (section 13)? What would AMD need to see to consider it?
2. How does a developer work from an IDE with the harness in the microVM?
3. Can routine pushes to a feature branch go without an approver, with protected branches still needing one?
4. Is there a place for an interactive profile with the same guarantees and different defaults, beside the production profile?
5. For harnesses GAS does not cover yet, is DefenseClaw's connector acceptable as the interim control?
6. In what order do the open PRs land, so each part of this document can be marked as on `main`?

## Appendix. Where v1's sections went

| v1 section | In v2 |
|---|---|
| §1 Summary, §5.1 One question | Replaced by section 1: one governed path |
| §2 Issues with the current GAS design | Section 2 (corrections) and sections 6 to 9 (what each issue became) |
| §4.1 GAS as built | Section 3 (the microVM now holds the harness) |
| §4.2, §4.3 DefenseClaw enterprise-managed, the sidecar | Unchanged in v1; relevant here only for the trusted-connector test (section 6) and bundle delivery (section 10) |
| §5.3 One policy | Sections 5 and 10 |
| §6 With a native connector | Dropped. Native tools return as a proposal in section 13 |
| §7 Without a native connector | Became the design: sections 3 and 4 |
| §8 Telemetry | Section 9 |
| §9 Security analysis | v1's threat tables still describe the threats; the controls are now GAS's (sections 3 to 5) |
| §10 Failure modes | Section 15 |
| §11 Developer experience | Section 12 |
| §12 Alternatives | The "connector on the GAS run tool" row is now the design |
| §13 Answers to the GAS objections | Section 11 (numbers) and section 13 (native tools) |
| §14 Open questions | Section 18 |
