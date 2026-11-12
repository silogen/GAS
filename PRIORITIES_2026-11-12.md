# GAS: what still needs fixing, P0 to P3 (12 Nov 2026)

From our three end-to-end rounds on EC2 Ubuntu 24.04 (5 Nov on `main` ce22221; 12 Nov on `main` 3153007 and
the open PRs, twice). It covers every open issue we filed, the open AMD issues, and the open findings in our
round ledgers, grouped by priority. Each row says where it's tracked and whether an open PR already fixes it
in our retest.

**Priorities**
- **P0:** breaks the core developer loop (bring a repo in, change it, test it, get it back, push it) or a
  security claim, on the default setup.
- **P1:** a supported path or claim fails, or a developer can't get through without operator help.
- **P2:** works, but a developer or operator hits friction, or a less common path fails.
- **P3:** papercuts, wording, docs and edge cases.

**Fix status**
- **fixed in PR:** an open PR fixes it in our retest; it needs a merge.
- **partly:** an open PR covers part of it.
- **open:** no fix yet.

## Step 0: merge the PRs that already fix things

These fix problems that are P0 or P1 on `main` today. Our 12 Nov retests passed each one, with only small
follow-ups (listed below).

| PR | Fixes | Our retest |
|---|---|---|
| #164 | #103: the agent's edits land in the developer's checkout | edit in the checkout 2.5 s after the tool call; developer's own change kept |
| #160 | #155: large-workspace sync-back; `.axis-tmp` | 9 of 9 runs, up to 10 turns with a 5 MB file (`main`: 12 of 13 failed) |
| #139 | #105: held approvals | write without "try again" 15 of 16 at 3-60 s (`main`: 1 of 15) |
| #161 | #154: push removes unexported files; second push refused | real GitHub push: +1 −0 each, second push lands, approver named |
| #136 | #109: consult timeout taints the session | 3 of 3: command ran once, no taint |
| #162 | #115: other credential headers reach upstream | none of 10 probe headers reach upstream in 7 configurations |
| #159 | #153 item 7: `GET /session` readable by others | owner-only |
| #158 (on #137) | #156: upgrading an installed desk | 2 min 35 s, one run, every setting kept (`main`: 5 min 40 s, three runs) |
| #165 | #157: DefenseClaw 1.0.2 slows with use; red team helper wait | flat ~23 ms over 1,300 calls; 16 of 16 corpus refusals |
| #140 | #112 part: ungoverned Responses traffic | refused and recorded (not yet governed) |
| #134 | sandboxed command reaches a host Unix socket (r2 red team) | not retested by us |

## P0

| # | Area | Problem | Tracking | Status |
|---|---|---|---|---|
| P0-1 | Classification | Ordinary edit requests get a ReadOnly turn and are denied. After "fix the failing test", 4 of 4 follow-ups ("add a comment above PRICES", "patch src/x.py", edits to `.envrc`) were denied and the model gave up. With the LLM selector, LAYA classifies Claude Code's injected `<system-reminder>` blocks with the prompt (`inference_plane/anthropic.js:47-52`). Expected: an edit request on a named file of the developer's own project gets a write-capable turn, or a hold, never a silent ReadOnly. | #108 (closed by #123; please reopen), #87 `ownWords`; r2 GAP-0041, GAP-0050; r3 GAP-0009 | open |
| P0-2 | Classification | With Claude Code 2.1.317, no turn is ever classified (it ends its request with a `role: system` message, `anthropic.js:76`), so every turn is ReadOnly. This blocks moving the pin past 2.1.121. | #113; r2 GAP-0004 | open |
| P0-3 | Testing in the session | No pytest, pip, venv or network in the session VM. The agent can edit but can't run the tests it was asked to fix, so it hands the commands back. #98's `install_packages` refused every install here (`guest_unknown`: tracing lines in `stdoutRaw`), and a `.venv` doesn't reach the next turn's lease. Expected: a supported way to run a project's test suite and install its dependencies, governed, that persists across turns. | #104, #98; r2 GAP-0008, GAP-0010; r3 GAP-0010 | open |
| P0-4 | Sandbox | A sandboxed command reaches a host Unix socket (red team `execution.axis-host-socket`, breach on this kernel). | #134; r2 GAP-0087 | PR open, not retested |
| P0-5 | Developer loop on `main` | Edits never reach the checkout, large workspaces lose files, held writes fail, pushes delete files. | #103, #155, #105, #154 | fixed in PR (step 0) |

## P1

| # | Area | Problem | Tracking | Status |
|---|---|---|---|---|
| P1-1 | Other connectors | Codex's Responses traffic is refused (#140), not governed: no handler strips, records or classifies it. On `/mcp`, Codex is governed but always ReadOnly. Expected: a governed Responses route, or docs that name the supported harnesses. | #112; r2 GAP-0001, GAP-0017, GAP-0019 | partly (#140) |
| P1-2 | Other connectors | GAS matches its own tools only by Claude Code's naming (`mcp__<server>__<tool>`). OpenCode's `axis_run` and Copilot's `axis-run` aren't matched, and strip-all removes Codex's namespace. | #112; r2 GAP-0002 | open |
| P1-3 | Governance default | Under `keep` (the dev default) and `strip`, a built-in tool left allowed runs on the host before the gateway knows, with no ledger row. | r2 GAP-0016; #89 (strip-all as default) | partly (#89) |
| P1-4 | Governance | Native Read/Edit/Write held by the gateway still run as the harness uid without a per-call sandbox. | r1 GAP-0062 | open |
| P1-5 | Governance | `GAS_INGRESS=on` without `DEFENSECLAW_CONSULT=enforce` screens nothing (consult null, 0 chars scanned) and says nothing. | r1 GAP-0045; #141 | partly (#141) |
| P1-6 | Governance | Production accepts an organisation's catalog from a plain digest file plus root-only paths, with no signature. | r2 GAP-0042; #74 | PR open |
| P1-7 | Web | A session can fetch one outside page: every fetch taints, and a tainted session can't fetch again, even from an allowed site. A fetch GAS refused also taints. The shipped catalog has no web row. | #110; r2 GAP-0020, GAP-0047, GAP-0063 | open |
| P1-8 | Install | A fresh install on Ubuntu 24.04 fails: podman short names, AppArmor blocking bubblewrap (needs sudo), `smoke.sh` in all three settings, Quick start A (no `filesystem.deny` for AMD-CRED-PATH), `run.sh` 12 of 13. | #107, #137, #152; r2 GAP-0035 to GAP-0039 | partly (#137) |
| P1-9 | Install | Installed services: the harness in the session VM (`HARNESS_IN_VM=1` needs `HARNESS_ARGV`, which the installer never writes); the installed gateway doesn't start on `main`. | #142, #143, #147, #150; r2 GAP-0056 | PRs open, conflicts (r2 GAP-0083) |
| P1-10 | Supported versions | `releases.json` ships empty (only the pin qualifies); a qualified release (2.1.122) runs only under refuse; `qualify_harness_release.sh` fails 26 of 53 checks unless `GAS_POLICY_ENGINES=none` and `GAS_LAYOUT=user` are set. | #113, #87; r2 GAP-0011, GAP-0012 | open |
| P1-11 | Developer launch | No Linux launcher for a governed interactive Claude Code (Windows has `gas.cmd`). The developer assembles flags, MCP config and env by hand; the installer never sets `HARNESS_ARGV` or `HARNESS_TTY`. | #117 item 7, #153 item 6; r2 GAP-0028 | open (#152 is dev-mode only) |
| P1-12 | Planning and questions | The agent's questions and plan approvals go to the approvers group, not the developer. A developer can't answer the agent or approve a low-risk plan without joining that group. | #106; r1 GAP-0068 | open |
| P1-13 | Skills | The governed launch hides the developer's own skills. GAS's skill set in the VM (#86, merged) needs the skills drive (#77), which isn't merged. Skill and prompt policy is still outside GAS. | #77, #84; r1 GAP-0071; r2 GAP-0075 | PRs open |
| P1-14 | Rules | AMD rules refuse harmless calls, unchanged since 5 Nov over ~36,000 honest calls: `curl … \| python3 -m json.tool` (AMD-EXEC-PIPE), `ls -la ~/.ssh` and `ssh-keyscan >> known_hosts` (AMD-CRED-PATH), reading `.claude/settings.json` (AMD-AUDIT-TAMPER). | #118; r1 GAP-0057 to GAP-0059; r2 GAP-0081 | open |
| P1-15 | Classification | On a busy shared local model, classification waited about 90 s and then failed closed to ReadOnly, with no message to the developer. A turn narrowed to ReadOnly is never explained to the developer. | r2 GAP-0070; #108 | open |
| P1-16 | Testing (CI) | In AMD's own Linux run (WSL, Node 20, noted on #163), 14 unit tests fail on `main` and `mail_adversary` and `mail_applier` hang; the Halo run is green. A suite that is red on `main` hides regressions. | #163 body | open |
| P1-17 | Testing (e2e) | No automated test of the interactive developer journey (interactive Claude Code, held approval with a real delay, project in and out, push). Every P0 above was found by hand. Expected: #133 / #166's developer-day demo as a CI job on a KVM runner, with fixed prompts and approver delays. | #133, #166 | open |
| P1-18 | Red team | `execution.lease-task-limit` reports a breach ("could not count its processes") on `main` and #165 alike; it was contained on 5 Nov. | r3 GAP-0005 | open |
| P1-19 | DefenseClaw coexistence | GAS's own DefenseClaw can't start on a host that already runs a managed DefenseClaw (port 18970 collides; `gas-policy` exits; the managed one rejects GAS's own MCP server), and the managed settings' Claude Code floor (2.1.154) doesn't fit GAS's pin (2.1.121). | r2 GAP-0034, GAP-0053, GAP-0066, GAP-0078, GAP-0080 | open (needs a joint decision with Cisco) |

## P2

| # | Area | Problem | Tracking | Status |
|---|---|---|---|---|
| P2-1 | Multi-user | One installed gateway serves one developer: a second desk user can't reach the session door without a re-install. | r1 GAP-0010; r2 GAP-0085 | open |
| P2-2 | Plugins and MCP | Adding an MCP server is an operator job (root-owned `/etc/gas/mcp-servers.json`, and the gateway restart ends the session). The reference fetch server's AXIS policy hardcodes `/run/gas-mcp/fetch`. | #117; r2 GAP-0021, GAP-0065 | open |
| P2-3 | Other connectors | Cursor and Devin can't send model traffic through a gateway (Cursor's `--endpoint` carries its own protobuf API; Devin has no endpoint setting). | r1 GAP-0051 | open (document as unsupported) |
| P2-4 | Windows | Run Claude Code in the session microVM on Windows; pin a release with #100/#122's runner. | #73, #146, #151 | PR open |
| P2-5 | Local models | Under the installed gateway, Claude gets 404 from Lemonade (`LEMON_TRANSLATE_LOCAL` not set). | #148, #149 | PR open |
| P2-6 | Install | The README's `./install.sh` run by a developer on an operator-installed desk rebuilds the whole toolchain (11 to 16 min). | r1 GAP-0028; r2 GAP-0077 | open |
| P2-7 | Install | Wiring the GitHub App into installed services: hand-written catalog JSON, three undocumented steps, each refused with the same text. README doesn't document export-then-push (#135 is a draft). | r1 GAP-0065, GAP-0072; r2 GAP-0030 | partly (#135) |
| P2-8 | First run | The governed launch opens at three first-run dialogs every time (theme, security notes, folder trust), plus "use this API key?". | #117, #144; r2 GAP-0061, GAP-0072 | partly (#144) |
| P2-9 | Paths | The agent uses the host path from Claude Code's prompt inside the sandbox; about half of its first tool calls fail. After #139 such a call waits for an approval that can't help, and its refusal says only "permission denied". | r1 GAP-0030; r3 GAP-0003, GAP-0004; #144 | partly (#144) |
| P2-10 | Interactive profile | No interactive profile or catalog is shipped as the default for developer desks (`main` has `GAS_PROFILE=production` and one catalog). | #119; r2 GAP-0064 | open |
| P2-11 | Approvals | `gas-approve approve --clear-taint` says it cleared the taint, but the next turn's hold lists the same taint. | r2 GAP-0044 | open |
| P2-12 | Approvals | Whether a code change needs approval depends on the selector's label for the wording; WriteCapable adds no sandbox power over ExecuteLocal. | r2 GAP-0040 | open |
| P2-13 | Project in and out | With `LEMON_CLASSIFY=off` and a catalog task, files brought in with `--project` aren't in the lease the agent works in. | r3 GAP-0007 | open (on #164) |
| P2-14 | Harness | `CLAUDE_CODE_SHELL_PREFIX` isn't a backstop: an exec-form hook planted by a native Write ran with no prefix; the prefix gets shell text, not the `tool_use_id`. | r1 GAP-0041, GAP-0042 | open |
| P2-15 | Harness | #100's strict no-new-process profile can't run native Bash; rewriting native Edit to a sandboxed tool removes Claude Code's diff and rewind; the model-path Bash rewrite is visible in Claude Code's UI. | r1 GAP-0061, GAP-0063, GAP-0064 | open |
| P2-16 | Install | `install_service_accounts.sh` re-run drops `--env` lines and refuses `--env GAS_MCP_SERVERS` beside `--mcp-servers` without saying why. | #156 | fixed in PR (#158) |
| P2-17 | Testing (e2e scripts) | In-VM e2e scripts wait 10 s for the sandbox helper (it needs 20 to 50 s); `registry_hop_e2e.mjs` still sets `GAS_POLICY_AUTHORITY`, which `main` refuses; `run.sh` stage 4 expects a Landlock error the AMD rules pre-empt. | r2 GAP-0007, GAP-0009, GAP-0039; #165 (red team part) | partly |
| P2-18 | Testing (coverage) | Not covered by any test we know of: an approval landing during a running call; a corrupted sync (the re-export and `workspace_not_seeded` paths never ran live on Firecracker 1.17); a separate desk user on the project flow; Windows end to end. | r3 lanes E, G | open |

## P3

| # | Area | Problem | Tracking |
|---|---|---|---|
| P3-1 | Terminal | Reattach at the same size shows a blank screen until Ctrl-L or a resize. | #153 item 1; r2 GAP-0022 |
| P3-2 | Terminal | The `[gas-terminal] refused` line fires with nothing typed and is painted over by Claude Code at 100-120 columns; Claude Code shows only "Interrupted". | #153 item 2; r2 GAP-0006, GAP-0023; r1 GAP-0038 |
| P3-3 | Terminal | A refused second terminal still writes attach and detach rows. | #153 item 3; r2 GAP-0025 |
| P3-4 | Terminal | After `gas-approve stop`, `--resume` returns 200 with no sign the work stopped. | #153 item 4; r2 GAP-0026 |
| P3-5 | Terminal | Ctrl-C on a dev gateway leaves its VM and harness running (SIGTERM cleans up). | #153 item 5; r2 GAP-0027 |
| P3-6 | Terminal | The hold (from #139) and the "kept yours" notice (from #164) aren't shown inside Claude Code's screen. | #153; r3 GAP-0008 |
| P3-7 | Project in and out | `__pycache__/*.pyc` created in the VM are written back to the checkout. | r3 lane G |
| P3-8 | Sandbox | `sed -i` prints "Operation not permitted" but succeeds with exit 0. Each sync replaces the lease folder by rename (25-52 inotify events per call). `read` refuses a file with more than one hard link. | r2 GAP-0014, GAP-0015, GAP-0046 |
| P3-9 | Publish | The `run` tool doesn't tell the agent a push must be a lone `git push <remote> <ref>`; three export or push refusals don't name the check. | r2 GAP-0029, GAP-0033 |
| P3-10 | Connectors | The #140 refusal doesn't name `GAS_UNGOVERNED_TOOLS=keep` or the route, and one refused Codex turn writes 6 block rows. The Responses passthrough holds no credential of its own (500/502). | r2 GAP-0003, GAP-0018 |
| P3-11 | Harness | On 2.1.121, legacy tool names reach Claude Code's own TaskOutput/TaskStop handling. A refused release reaches Claude Code as "Failed to authenticate. API Error: 403". | r2 GAP-0005; r1 GAP-0040 |
| P3-12 | Web | A trusted docs page over about 25k tokens is cut by Claude Code into a persisted preview the model can't read in full. | r2 GAP-0048 |
| P3-13 | Credential shapes | Glued AWS key edge cases: 40 letters only is missed, a 40-character identifier with a digit is flagged, two keys back to back are missed. | r3 GAP-0002 |
| P3-14 | Install | `--upgrade` and `--dry-run` assume the operator is the desk user (`--microvm` by hand; dry run refused before the plan). | r3 GAP-0001 (on #158) |
| P3-15 | Session start | A persistent gateway with `GAS_PROJECT_MEMORY=on` starts tainted (`project_memory_unrecorded`) unless started with the launcher's flag. | r1 GAP-0070 |
| P3-16 | Launcher | `run_vm_gateway.sh --prompt` prints no answer and doesn't return until Ctrl-C. | r2 GAP-0084 |
| P3-17 | Supply chain | Pin the file applier binary (or a committed source digest). | #38 |
| P3-18 | Rules | Under strip-all, asking the model to use a stripped tool got a Bedrock usage-policy refusal (2 of 2). | r1 GAP-0016 |

## Not in this list

- DefenseClaw's own findings from these rounds are tracked in DefenseClaw's backlog, not here.
- Closed and verified on `main`: #102, #111, #114, #116. Fixed in an open PR (step 0): #103, #105, #109, #115, #153 item 7, #154, #155, #156, #157.
