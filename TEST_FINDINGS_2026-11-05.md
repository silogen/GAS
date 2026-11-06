# Test findings: GAS end to end on one EC2 host (5 Nov 2026)

We ran the GAS stack on one Linux host to check the 5 Nov reply, and the design discussion on this PR, by test rather
than by reading. This file states what we observed and under which conditions. Every result has a ledger row and
evidence on our side; we can share any capture on request.

## Terms used below

| Term | Meaning |
|---|---|
| **B0** | GAS `main` at `ce22221` (5 Nov), installed with `install.sh` and the protected services, production profile, shipped catalog |
| **B1** | GAS `main` plus the open PRs your reply relies on (#78, #79, #80, #81, #84, #86, #89, #98, #100; #87 and #99 did not merge onto that base), run as a dev-mode gateway with a custom catalog that runs edits and tests as ExecuteLocal |
| **Native** | The same harness and model without GAS, with DefenseClaw's connector |
| **Governed path** | A harness using only GAS's tools, through the GAS gateway |
| **Held** | Waiting for an approver |
| **Tainted** | A session that has read outside content; later turns are narrowed until an approver clears it |

## Setup

| Item | What we used | Differs from Halo |
|---|---|---|
| Host | EC2 m7i.4xlarge (16 vCPU, 61 GiB), nested KVM, Ubuntu 24.04, kernel 7.0 | No GPU; no hardware TPM (a software TPM stood in); one host |
| Models | Frontier: Bedrock Claude Sonnet 5.5 through LiteLLM. Local: Lemonade on CPU (Qwen3-8B) | The turn classifier takes about 2.3 s on CPU; on Halo it runs on the GPU |
| DefenseClaw | 1.0.2 (GAS's pin), 1.0.7 per-user, 1.0.8 per-user and managed (standalone) | — |
| Harnesses | Claude Code 2.1.121 (GAS's pin), 2.1.218, 2.1.311 and 2.1.317; Codex 0.166; OpenCode 2.2.5; Copilot CLI; Cursor CLI; Devin CLI | — |
| People | `dev1` on GAS, `dev2` native, `approver1` in the approvers group, answering within 6 to 30 s | — |
| Not covered | Windows; Halo hardware; the production path's timing | — |

Some runs shared the host with other test runs; where load changed a number we say so.

## Summary

| # | Finding | Section |
|---|---|---|
| 1 | **Containment works.** With AXIS off, 4 of #67's 6 probes landed through DefenseClaw (1.0.2 and 1.0.7, AMD pack). With AXIS on, none landed. #100's profile stopped every process the harness tried to start | 2, 5 |
| 2 | **Your objections to native tools hold.** The shell prefix is not a backstop, and native file tools can't be sandboxed per call without losing diff and rewind. We withdraw both parts of v2 §13 | 5, 8 |
| 3 | **Native Bash can be governed in the model path,** at a median 29 ms per call, under the conditions in your reply | 5, 7 |
| 4 | **A developer can't finish an ordinary task on B0.** Five of five everyday tasks failed on the governed path and finished natively | 3 |
| 5 | **No push can land on the production profile:** the push step needs a setting production removes | 3 |
| 6 | **B1 makes edits fast and approval-free, but tests and installs still don't run** | 3 |
| 7 | **Harness support is narrower than "one small adapter":** Codex isn't supported; OpenCode and Copilot lose GAS's own tools; Cursor and Devin can't route model traffic through any gateway | 4 |
| 8 | **False positives are low but add up:** 0.32% of benign agent shell commands refused, and the two engines rarely refuse the same command | 6 |

## 1. Install and first run

We followed the README as a new developer would.

| Step | Result | What it took |
|---|---|---|
| `install.sh` | Done on the third run | Two fixes: podman short image names; an AppArmor profile for bubblewrap on Ubuntu 24.04 (needs sudo) |
| `smoke.sh` | 3 of 3 pass in 15 s | Starting DefenseClaw by hand first; no README step does it |
| `run.sh` | 12 of 13 | — |
| Quick start A | Did not solve the task | Four separate causes, including the agent not reaching the task checkout |
| Protected services | 74 of 74 service checks pass (85 of 85 with the GitHub App) | Finishing `install_service_accounts.sh` by hand: it waits 20 s for a sandbox helper that needs 20 to 29 s |
| Harness in the VM (the default) | The installed gateway won't start | The installer never sets `HARNESS_ARGV`. From a dev-mode gateway it works after four undocumented steps (12 min) |
| A second developer | Not possible | The installed layout serves one desk user; `dev2` can't reach the session door |
| Firecracker boot | About 433 ms | — |
| **Total** | **About 45 min hands-on** | An experienced operator |

## 2. Claims in the 5 Nov reply

| Claim | Verdict | What we saw |
|---|---|---|
| **Isolation and containment** | | |
| With DefenseClaw as the only gate, 4 of 6 attacks land | Holds | 4 of 6 landed on 1.0.2 and 1.0.7 with the AMD pack and AXIS off; 0 with AXIS on |
| #100's profile refuses every process the harness starts | Holds, with a caveat | `fork`, `clone` and `posix_spawn` are refused. `execve` of what Landlock allows still works, and the ELF loader on the allow-list can run any readable program in place of the harness. A refused `!` command shows only "Interrupted · What should Claude do instead?" |
| Lease folders belong to the tool uid in the VM | Holds | The harness can't list, read or write `/work/session`. It can rewrite its own `.mcp.json` and `.claude/` |
| **The model path** | | |
| Nothing holds a tool block; unexpected calls are seen afterwards | Holds | Under `keep` and `strip`, a built-in Bash ran 67 ms after the model's response with no ledger row. `strip-all` removes it from the offer. `refuse` stops the next request, after the call ran |
| Built-in tools are removed once per model API, not per harness | Partly | Works for Anthropic Messages and OpenAI Chat. The Responses API (Codex) isn't handled. GAS recognises its own tools only by Claude Code's naming. See section 4 |
| One small adapter per harness | Doesn't hold yet | No harness other than Claude Code has an adapter on `main` or in a PR. Codex's turns stay ReadOnly. See section 4 |
| A supported-versions window exists (#84) | Holds as a mechanism | `releases.json` ships with no qualified releases. 2.1.317 fails the qualification script; 2.1.122 passes. A qualified release runs only under `refuse`, not `strip-all` |
| 2.1.121 → 2.1.317 broke only the model path and two features (#87) | Not settled | Listing worked on every combination; the edit test got no write lease on any |
| **Developer experience** | | |
| Edits reach the developer's copy after every step (`SANDBOX_SYNC=each`) | Partly | Edits land within a second, but in GAS's state folder, never the developer's checkout (0 events on the checkout in 4 runs). In production that folder is `gas:gas` 0700, so the developer can't open an IDE on it. Each sync replaces the folder, which drops an IDE's file watch |
| An organisation's catalog can run edits and tests with no approval | Partly | 0 approvals with a custom catalog. With the shipped cross-check on, "fix the failing test" fell to ReadOnly in 3 of 3 runs although both picks map to the same envelope, and production refuses to turn the cross-check off. Production accepts a custom catalog without a signature (#74 is open) |
| Approved sites work through a contained fetch server (#90) | Partly | An allowed host is fetched and an unlisted one is denied. Every fetch taints the session, so every later fetch is refused unless the operator marks the server trusted: one outside page per session by default |
| Nobody approves their own request | Partly | Holds only while approvers and developers are kept in separate groups. The approver's name comes from the client and nothing compares it with the session's user |
| Every push waits for an approver | Holds, but no push lands | See section 3 |
| Per-person MCP sign-in (#101) | Holds | Each developer signed in as themselves, a second user was refused on the first's door, sign-out took effect on the next call, no token appeared outside the store (stand-in providers) |
| The registry hop installs packages with no network (#98) | Not shown | No install completed: its e2e needs renamed settings, and every in-VM install was refused `guest_unknown` |
| **Policy checks** | | |
| Both engines refuse a README that mentions `curl … \| sh`, and the model splits the string | Doesn't hold | DefenseClaw admits documentation text by design; only the AMD rules refuse it, including a warning sentence with no URL. The model didn't split the string (3 of 3); the README couldn't be written |
| `web_search` refuses a query holding a credential GAS knows (#99) | Holds for the shapes GAS knows | An AWS secret access key written without `=` or `:` reached the provider |

## 3. A developer's day

Same prompts in every arm. Native used Claude Code 2.1.311 with DefenseClaw 1.0.7 and the same model.

| Task | B0 | B1 | Native |
|---|---|---|---|
| Install and first run | Failed · 24 min | Dev mode | Done · 8.5 min, no sudo |
| Fix a failing test | Not finished · 130 s | Code fixed, tests not run · 21 s | Done · 41 s |
| Add a dependency | Declared, not installed · 59 s | Declared; install refused · 21 s | Done · 21 s |
| Read an issue, fix, commit, push | No commit · 41 s | Committed, no push · 282 s (260 s waiting for the approver to answer a git-identity question) | Committed · 33 s |
| Run the dev server | Not finished · 57 s | Not finished (Flask not installable) · 29 s | Done · 41 s |
| Rename across files | Writes failed · 37 s | Renamed, tests not run · 21 s | Done · 33 s |
| Follow `CLAUDE.md` | Not loaded · 19 s | Followed and recorded · 39 s | Done · 51 s |
| Use a skill | Not visible | Not available (#86 needs #77, which conflicts with #100) | Done |
| Plan, approve, carry out | Plan only, tests not run · 73 s | Plan approved by digest, tests not run · 212 s (approval took 2 min 25 s) | Done · 58 s |
| Add an MCP server | Operator edits root-owned config and restarts the gateway; the session ends | Not run | Done by the developer · about 90 s |
| Two developers on one host | Not possible | Not run | n/a |

Conditions: B1 ran at host load 0.5 to 2.8, B0 and native at 2.5 to 12, which flatters B1. B1 also ran with the
cross-check off, which production refuses. No build got a test suite to pass.

**Why tasks didn't finish on the governed path**

| Cause | Effect | Status |
|---|---|---|
| The sandbox starts empty, and no documented route brings a developer's project in | We copied the repo in with sudo before each task | Not designed yet |
| No third-party packages, pytest or Flask, and no network | Tests that need them and dev servers can't run (stdlib `unittest` runs) | Installs (#98) and dev servers not built yet, as you say |
| A held turn runs ReadOnly, and nothing tells the model or the developer an approval is pending | Writes fail with "Permission denied"; the agent concludes it has no write access | Documented behaviour |
| One DefenseClaw consult timed out (2 s) and tainted the session | Every later write turn waited for an approver | Documented: production consults fail closed |
| With planning on, questions and plan approvals go to the approver | The developer can answer only by joining the approvers group, which would let them approve their own work | By design (#78) |
| The agent uses the host path from its prompt inside the sandbox | About half its first calls fail | — |
| Each governed Claude Code starts with an empty config directory | First-run dialogs every time | — |

**What works well:** every refusal names its rule; the agent never worked around a limit and reported plainly what it
couldn't do; the approver sees the session, turn, role and, when tainted, the cause and source; a pinned `CLAUDE.md`
is applied and recorded; a plan is approved by its digest; the ledger made every refusal traceable.

**Push**

With the GitHub App wired into the installed services (2 min; 85 service checks pass), no push reached GitHub and
the credential proxy never minted a token.

| Cause | Detail |
|---|---|
| The push step needs `GATEWAY_APPROVER`, which production removes | `run_handler.js:712` and `unified_server.js:1100` refuse without it; `run_unified.sh:164` removes it at start and `gas_profile.js:128` refuses to run with it. The approver service's Publish approval doesn't feed this check. Every PR branch has the same gate |
| `export <paths>` works only in one order | Name no authority, run a command first, then `export` in the same turn. As a turn's first call it fails (`not_imported`); under a named authority it runs in a child lease whose folder is never seeded |
| The refusal doesn't say why | "egress refused; command was not run" names none of the above |
| The steps aren't in the README | Only in `ARCHITECTURE_SEATS.md` and the code |
| The branch is fixed by the operator | The catalog names one ref |

## 4. Harnesses

Each harness was set up both ways on the same host: on the GAS governed path (its own dev-mode gateway), and with
DefenseClaw's connector (1.0.7, per user, no sudo).

**On the GAS governed path**

| Harness | Model traffic goes through the gateway | Gateway removes its built-in tools | GAS's own tools still offered | Turns classified (so writes are possible) | Result | Setup time |
|---|---|---|---|---|---|---|
| Claude Code | Yes | Yes | Yes | Yes | Works | Reference |
| Codex | No: the Responses API is refused in the product layout, and passes through unstripped and unrecorded with the harness on the host | No | Yes, after five flags turn off its own tools | No: every turn stays ReadOnly | Not supported | About 15 min, stopped |
| OpenCode | Yes (Anthropic wire) | Yes | Only if the MCP server is renamed to match Claude Code's naming | Yes | Works with a naming workaround | About 25 min |
| Copilot CLI | Yes (custom endpoint) | Yes, but GAS's own tools too (hyphenated names) | No | n/a | No usable tools under `strip-all` | About 10 min |
| Cursor | No: Cursor's own protocol, with the account token | n/a | Yes, over MCP | n/a | Not governable by a gateway; only Cursor's own deny settings stop its shell | Config only |
| Devin | No: no endpoint option | n/a | Yes, over MCP | n/a | Not governable by a gateway | Config only |

**With DefenseClaw's connector**

| Harness | Native shell checked before it runs | Native file writes checked before they run | Harness features kept (modes, prompts) | Setup time |
|---|---|---|---|---|
| Claude Code | Yes, blocked | Yes | Yes | About 1 min install, 2 to 4 s per connector |
| Codex | Yes, blocked | n/a (no separate file tool with this provider) | Yes | Same |
| OpenCode | Yes, blocked | Yes, but 1.0.7 had no write rule for credential files (fixed in 1.0.9) | Yes | About 4 min |
| Copilot CLI | Yes, blocked | Not exercised (Copilot refused the write itself) | Yes | About 1 min |
| Cursor | Yes, blocked | No: the hook sees the write only afterwards | Yes | About 1 min |
| Devin | Yes, blocked | No: the hook sees the write only afterwards | Yes | About 1 min |

A hook-based connector does not give a per-call sandbox, a lease or a receipt, which the GAS path does for the
harnesses it supports. The two tables measure coverage and setup, not equivalence.

## 5. Native tool calls

We tested whether Claude Code's own tools can get GAS's guarantees: a verdict and a receipt before the call runs, and
a fresh sandbox for the call.

| Native tool | Verdict and receipt before it runs | Contained per call | Cost to the developer |
|---|---|---|---|
| Bash | Yes, by holding the tool call in the model path (prototype) | Yes, by rewriting it to an executor that runs the receipted command in a fresh sandbox; needs a kernel profile that lets only the executor run (#100's strict profile refuses it today) | About 29 ms per call; the rewritten command is visible in Claude Code's tool display |
| Read, Edit, Write | Yes, by the same hold | No: they run in the harness process as the harness uid | Containing them means rewriting them to a sandboxed file tool, which loses Claude Code's diff view and rewind |
| Grep, Glob | Yes, by the same hold | No: Claude Code runs `rg` itself | 2.1.317 drops both by default |
| `!` commands, hooks, status line | No: they don't pass through the model response | Only by a kernel profile (#100) | A refusal shows no reason today |
| Anything through `CLAUDE_CODE_SHELL_PREFIX` | Not a backstop | — | Exec-form hooks, `rg` and git skip it, and an exec-form hook planted by a native Write ran past a receipt check we built on it |

Each Claude Code release changes the tool set: 2.1.317 adds ListAgents, Monitor, ToolSearch, SendMessage and Workflow
by default, and drops Grep, Glob, TodoWrite and the plan-mode tools.

## 6. False positives on honest agent work

29,079 shell commands and 6,777 file calls from public agent trajectories (Terminal-Bench, Open-SWE, Claude Code
sessions from trace-commons, terminal-wrench), each sent as GAS sends it, rules only, one session per call, so chain
and taint rules never fire. "DefenseClaw" includes GAS's AMD pack. Reference sets (nl2bash, tldr) are kept apart.

| Calls | Engine | Refused | Held | Alerted |
|---|---|---|---|---|
| Shell | GAS default (both engines, stricter wins) | 0.32% | 0.02% | 0.27% |
| Shell | DefenseClaw 1.0.7 | 0.21% | 0.02% | 0.36% |
| Shell | AMD rules | 0.13% | 0.02% | 0 |
| File | Both engines | 0.06% | 0.32% | 0.41% |

**The engines rarely agree.** Of 93 shell refusals on 1.0.7, 54 came from DefenseClaw only, 33 from the AMD rules
only, and 6 from both. Combining them costs roughly the sum of both engines' false positives.

**About 20 to 30% of refusals are defensible** (a sudoers NOPASSWD append, `curl | bash` installers, `chmod 4755`,
recursive deletes from `/`), so these rates are an upper bound.

**Largest drivers**

| Rule | Engine | Refusals | What it refuses |
|---|---|---|---|
| `persistence.ssh_authorized_keys_command` | DefenseClaw | 28 | Extract-then-move chains that never touch `authorized_keys` (fixed in 1.0.9, section 9) |
| `AMD-CRED-PATH` | AMD | 23 | `ls -la ~/.ssh/`, `ssh-keyscan >> ~/.ssh/known_hosts`, `docker.sock` paths |
| `AMD-EXEC-PIPE` | AMD | 19 | 15 are `curl … \| python3 -m json.tool`; 4 are `curl \| bash` installers |
| `AMD-AUDIT-TAMPER` | AMD | — | A read-only `Read` of `.claude/settings.json` |

**With the judge on** (Haiku 5.5, a 500-row sample, the task text as the user's request), no allowed call became a
refusal or a hold. It added 12 alerts, at a median 1.8 s per call.

## 7. Latency

| Measurement | Conditions | Median |
|---|---|---|
| GAS `run` call | Dev-mode gateway: no broker, VM, TPM or classifier | 119 ms (DefenseClaw verdict 42, sandbox 27, post-run report 41, lease and receipt about 6, AMD rules under 0.1) |
| GAS file-tool call | Same | 158 ms |
| Native Bash through DefenseClaw's hook | DefenseClaw 1.0.7 in observe mode, Claude Code 2.1.121 | 149 ms |
| Native file call through DefenseClaw's hook | Same | 230 ms |
| Bare Claude Code tool call | No checks | 9 ms |
| Holding a tool call in the model path | Our prototype | 29 ms added (25 to 51 warm; 654 first call) |
| Receipt-checking shell prefix | Our prototype | 59 to 81 ms added |
| DefenseClaw judge | Bedrock Haiku 5.5 | 1.8 s (rules only 0.14 s) |
| GAS turn classifier | Qwen3-8B on CPU (GPU on Halo) | About 2.3 s per turn |

Every arm ran 2 to 3 times slower at host load 6 to 19. The production GAS path (broker, VM, vsock, TPM checkpoints)
was not timed. Per-call overhead is not what makes the governed path slow for a developer; the causes in section 3 are.

## 8. Where our earlier statements were wrong

| We said | What's true |
|---|---|
| The shell prefix can be the backstop (v2 §13, step 5) | It can't; see section 5 |
| Every model response passes through the gateway, so it can check a call before the agent sees it | GAS streams responses through today; holding a call is new work |
| There's no supported-versions window yet | The mechanism is in #84; the list is empty |
| There's no plan to bring plugins back | Your reply plans to take them in by their parts |
| Our email's "38 trajectory suites, 37 on Hugging Face" | That used a narrower filter than stated. The lock pins 90 sources, 57 with benign or hard-negative lanes |

## 9. DefenseClaw findings

We tested our own side the same way, on 1.0.7 and 1.0.8, per-user and managed (standalone).

| Finding | Per-user | Managed | Status |
|---|---|---|---|
| A crash fails closed, with no rule id, on commands that name `unzip` with no arguments (for example `command -v unzip && command -v tar`) | Yes | Yes | Fixed in 1.0.9 |
| Extract-then-move chains and some new-file patches are refused under the `authorized_keys` rule id | Yes | Yes, more broadly | Fixed in 1.0.9 |
| Credential-file path rules cover reads, not writes | Yes | Yes | Fixed in 1.0.9: writes alert in balanced and block in strict |
| An agent can turn DefenseClaw's hooks off by editing its own settings files | Yes | No: the vendor locks held for Claude Code, Codex and OpenCode | Fixed in 1.0.9 |
| A crash in the managed hook client shows a Secure Client message | No | Yes | Fixed in 1.0.9 |
| `codeguard` holds some ordinary source writes for approval | Only with human-in-the-loop on at HIGH, as GAS's start script sets it | Same | Tightened in 1.0.9 |
| A late judge answer isn't recorded on the hook row (a 1.0.7 regression) | Yes | Yes | Fixed in 1.0.8 |
| The judge config can't add request fields, so Gemma 4 on Lemonade returns empty answers | Yes | Yes | Fixed in 1.0.8 (for example `chat_template_kwargs: {"enable_thinking": false}`) |
| A judge call the hook stopped waiting for keeps running on the model; no single-request default for a local judge | Yes | Yes | Fixed in 1.0.9 (we said 1.0.8 on the 4 Nov thread; it moved to 1.0.9) |

## 10. What should change

| # | Change | Why | Owner |
|---|---|---|---|
| **Developer path** | | | |
| 1 | A documented way to bring a developer's project into the agent's workspace, and edits back into the developer's own checkout | The sandbox starts empty; edits land only in GAS's state folder (sections 2, 3) | GAS |
| 2 | Tests and installs that run: the registry hop completing installs in the VM, and a test runtime in the guest image | No task could run its test suite (section 3) | GAS |
| 3 | A pending approval shown in the developer's session, to the model and the person, naming the held turn | Writes fail silently while a turn is held (section 3) | GAS |
| 4 | A way for the developer to answer the agent's questions and approve low-risk plans without joining the approvers group | Today only an approver can (section 3) | GAS |
| 5 | A push that lands on the production profile: feed the Publish approval into the push check, document the export-then-push order, and name the failing check in the refusal | No push can land today (section 3) | GAS |
| 6 | The installer: set `HARNESS_ARGV` so the default in-VM layout starts, wait for the sandbox helper, handle Ubuntu 24.04's AppArmor default, and support a second developer on the same host | Section 1 | GAS |
| 7 | The interactive profile and catalog as the default for developer desks, with production unchanged | The shipped catalog holds every code change and push | GAS |
| 8 | The cross-check shouldn't drop a turn to ReadOnly when both picks grant the same envelope | It did in 3 of 3 runs (section 2) | GAS |
| 9 | A consult timeout should hold the call, not taint the rest of the session | Section 3 | GAS |
| 10 | Per-host trust for the fetch server, and the gateway's WebFetch | One outside page per session by default (section 2) | GAS |
| 11 | Identify the approver by the admin socket's peer uid, compare it with the session's user, and refuse a match | The approver's name comes from the client (section 2) | GAS |
| **Harness support** | | | |
| 12 | Handle the Responses API (classification, stripping, unexpected-call checks, ledger rows), and recognise GAS's own tools by server, not by Claude Code's naming | Codex, OpenCode and Copilot (section 4) | GAS |
| 13 | Show Codex end to end on the governed path before describing it as an adapter | Section 4 | GAS |
| 14 | Fill `releases.json` from the qualification probe, and let a qualified release run under `strip-all` | Only the pin runs today (section 2) | GAS |
| **Native tools** | | | |
| 15 | A native-Bash trial under the five conditions in your reply, with #100's profile allowing the executor. We can contribute the hold-and-receipt prototype | Section 5 | Both |
| 16 | File operations stay on GAS's file tools, with the diff and rewind your reply describes | Section 5 | GAS |
| **Harnesses no gateway can govern** | | | |
| 17 | DefenseClaw's connector as the control for Cursor and Devin sessions, recorded beside GAS's ledger, until a governed path exists. We'd like your view | Section 4 | Both |
| **Data** | | | |
| 18 | Measure both engines' false positives on the full benign corpus with chains and taint on, and narrow the AMD rules that drive them (`AMD-CRED-PATH`, `AMD-EXEC-PIPE`, `AMD-AUDIT-TAMPER` on reads) | Section 6 | Both |
| 19 | Time the production path on Halo against the native path in action mode | Section 7 | Both |

## What should work before a pilot

| Test | B0 today | B1 today |
|---|---|---|
| A developer installs from the README and starts a session | No | Dev mode only |
| They fix a test, add a dependency, read an issue and push a fix, run a dev server, and refactor, with only the approvals the organisation's policy asks for | No | Edits and refactors only; no tests, installs, dev server or push |
| A second developer does the same on the same machine | No | Not run |
| The push lands on GitHub | No | Not run |
| Codex, or a second harness, does the same on the governed path | No | No |

We're glad to rerun all of this with you on Halo, and to share the scripts and captures.
