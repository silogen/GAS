---
name: gas-developer-e2e
description: Manual, interactive end-to-end testing of the GAS developer journey, driven through tmux the way a developer types - install or upgrade a desk, bring a project in, ask interactive Claude Code for a change, approve a held write with a real delay, see the edit in the checkout, run tests, push through the GitHub App, and read the ledger to prove what happened. Use it to retest a PR or a release on a Linux KVM host, to reproduce a finding, to compare a PR head against main in the same harness, and to write results an engineer can act on. It covers host setup, the two layouts (installed services and dev-mode gateways), a shared host without root, the scripted checks to run first, tmux driving, the scripted approver, the journeys with their checks, evidence per run, ledger queries, reporting, and the pitfalls we hit. Not for unit tests or CI, which the repository's own suites cover (see gas-local-checks).
---

# GAS developer journey, end to end, by hand

This is how we tested GAS on 5 and 12 November 2026 (results in `TEST_FINDINGS_2026-11-05.md` and
`PRIORITIES_2026-11-12.md`, in #61). It is written so another team can repeat the same runs and get
numbers that compare.

## Principles

1. **Drive it like a developer.** Interactive Claude Code in a terminal, a real model, the developer's own words.
   `claude -p` and model-free scripts are useful for narrowing a bug, but a finding counts only once the
   interactive journey shows it. Several of our findings (reminder blocks reaching the classifier, the background
   request opening a turn, the model giving up after a refusal) never appear in `-p` mode.
2. **tmux is the keyboard and the screen.** Every keystroke is `tmux send-keys`, every observation is
   `tmux capture-pane`. That makes runs repeatable and leaves the screen as evidence.
3. **One variable at a time, with a control.** Run the PR head and `main` in the same harness, same prompt, same
   seed, same approver delay. A fix is "fixed" only when `main` still fails in that harness and the PR passes.
4. **Exact prompts, written down.** The classifier's answer depends on wording. Keep each prompt in a file and
   send the file, never retype it.
5. **The ledger is the truth.** The screen shows what the developer sees; `audit.db` shows what GAS decided. Check
   both on every run.
6. **Record every run**, including the ones that went wrong for reasons outside GAS (say why and exclude them;
   never drop them silently).
7. **Fair reporting.** What works is recorded as carefully as what fails.

## Host

- Ubuntu 24.04 on hardware with KVM, 8+ vCPU and 32 GB+. On EC2 we used m7i.4xlarge for host-AXIS runs and
  m8i.2xlarge with nested virtualization for the session microVM (`aws ec2 modify-instance-cpu-options
  --instance-id ID --nested-virtualization enabled`, instance stopped; needs a recent AWS CLI). Check
  `ls -l /dev/kvm`.
- Accounts: `gas` (services), `dev1` and `dev2` (developers), `approver1` (approvers group). One more operator
  account (`ubuntu`) runs installs.
- Toolchain: `stack/platforms/halo` and `tool_gating.env.sh` as the README says; Node 22; the Claude Code version
  GAS pins (`CLAUDE_CODE_VERSION` in `platforms/halo/versions.env`, the same release as `harness/releases.json`).
  A host's own `claude` may be older: check `claude --version` and write it into `build.txt`.
- Model route: a local LiteLLM on `127.0.0.1:4000` in front of the frontier model (we used Bedrock Sonnet 5.5),
  plus Lemonade for the local selector when testing `LEMON_CLASSIFY_MODE=llm`. Keep the key in a file
  (`~/.litellm/master-key`, mode 0600) and pass it by `$(cat FILE)` inside scripts on the host.
- GitHub: a throwaway test repository and a GitHub App installed only on it, for push journeys. Key at
  `/etc/gas/github-app.pem`, mode 0600, root.
- A seed project: a small Python repo with `.git`, one failing test, a `CLAUDE.md`, a developer-only file
  (`devnotes.txt`), `.envrc` and `.mcp.json`. Keep it as a tarball (`seed.tgz`) so every run starts the same.

## Two layouts

| Layout | What it is | Use it for |
|---|---|---|
| **Installed services** | `install.sh` + `install_service_accounts.sh`: `gas-*` units, production gateway on `:13400`, the session door, the approver | install, upgrade, operator and multi-user journeys, the "real desk" check |
| **Dev-mode gateway** | `gateway/run_unified.sh` or `unified_server.js` from a worktree, with its own `AUDIT_DB`, state dir, door socket, approver sockets and port | PR heads, A/B against `main`, many runs in parallel |

One worktree per build: `git fetch origin pull/N/head:pr-N && git worktree add ~/gasx/<lane>-pr-N pr-N`. Write
the SHA into every run's log.

When several people or agents share a host: give each lane a port range and a name prefix (tmux sessions,
`/tmp/<prefix>/`), and one owner for the installed services. Never bind the installed ports (13400-13499,
18970-18971) from a dev-mode run.

### A shared host where you have no root

Only the dev-mode layout runs there. What that leaves out, and why:

| Needs | Journeys |
|---|---|
| Runs as one user, dev-mode | J3-J9, J11, J12, J14, J15 |
| Root, or several accounts | J1, J2 (installs), J13 (two developers) |
| A test repository and a GitHub App | J10 |

- Work in a private directory of your own, with `TMPDIR` inside it, and give every run its own state dir,
  `AUDIT_DB`, door socket and approver sockets there.
- `source stack/platforms/halo/env.sh` in each shell. From a checkout the gateway starts only with
  `GAS_LAYOUT=user`. Point `AXIS_BIN` at the AXIS binary by its full path.
- The default policy engines are `defenseclaw,amd` (`GAS_POLICY_ENGINES`). With no DefenseClaw answering on
  `DEFENSECLAW_URL`, every call is refused `guard_unavailable`. Start a stand-in on a port of your own
  (`shared/testing/fake_defenseclaw_marker.js --port P --marker M`, with `DEFENSECLAW_URL` and
  `DEFENSECLAW_TOKEN_FILE` pointing at it), or set `GAS_POLICY_ENGINES=amd`, and record which.
- With one account the developer is also the approver. `APPROVER_SELF_APPROVE` (`off`, `ExecuteLocal`,
  `WriteCapable`) sets the most a developer may approve for their own plan; say in the report which you used,
  since a desk with a separate approver behaves differently.
- Keep model keys in files the scripts read on the host (`GW_ENV=<file>` for the scripts that take one); never
  print them.

## Scripted checks first

`stack/scripts/halo_*` already drive real Claude Code through a dev-mode gateway and check the ledger: most
with a real model (`GW_ENV=<file>` names the route), the harness ones with a scripted model
(`shared/testing/fake_anthropic.js`, no key). Run the one for the area a change touches before the interactive
journey: a failure there is cheaper to read. Each script's header says what it needs.

| Area | Script |
|---|---|
| Per-turn classification and leases | `halo_claude_perturn_e2e.sh`, `halo_claude_unified_e2e.sh` |
| Session microVM, harness in the VM | `halo_claude_session_microvm_e2e.sh`, `halo_claude_harness_vm_e2e.sh` |
| Terminal and door (J12) | `halo_claude_terminal_e2e.sh` |
| Revocation | `halo_claude_revoke_e2e.sh`, `halo_claude_sibling_revoke_e2e.sh`, `halo_claude_sibling_revoke_liveb.sh` |
| Ingress and taint (J11) | `halo_claude_ingress_e2e.sh` |
| Model auth | `halo_claude_model_auth_e2e.sh` |
| What a launch opens: prompt, skills, tools, memory | `halo_claude_harness_adapter_e2e.sh`, `halo_claude_harness_openings_e2e.sh`, `halo_claude_harness_vm_skills_e2e.sh` |
| Subagents | `halo_claude_delegate_e2e.sh` |
| Other harnesses (J17) | `halo_codex_unified_e2e.sh` |
| Installed gateway, each switch | `platforms/halo/smoke.sh` |
| The sandbox itself, and the live red team | `isolation_sandbox/scripts/e2e-firecracker.sh`, `redteam/run_halo.sh` |

## Driving Claude Code through tmux

`scripts/tmux-drive.sh` holds the helpers. Write the launcher for a dev-mode gateway first:
`scripts/claude-tty.sh STACK RUN_DIR WORK_DIR PORT TOKEN_FILE [MODEL]`, where `STACK` is the `stack/` of the
build under test. It takes the tool lists, isolation flags and environment from that build's
`scripts/tool_gating.env.sh`, so the run offers what that build's own launch offers (including
`ENABLE_TOOL_SEARCH=false`, without which releases after 2.1.121 hold the gateway's tools back). It starts
Claude Code in the `default` permission mode, as the product's terminal launch does; 2.1.317 otherwise starts in
auto mode, whose status line has no "for shortcuts". `CC_PERMISSION_MODE` picks another (record it). The pattern:

```bash
source scripts/tmux-drive.sh
td_start  cc-a12-1 170 50 "bash ./claude-tty.run"     # wide enough that Claude Code doesn't wrap the status
td_wait_for cc-a12-1 "for shortcuts" 60                # Claude Code is ready for input
td_send   cc-a12-1 "$(cat prompts/A.txt)"              # literal text, then Enter
td_wait_idle cc-a12-1 40 300                           # busy while "esc to interrupt" shows
td_capture cc-a12-1 out/tty-1-after-prompt.txt         # 400 lines of scrollback
```

- **Send literal text** (`send-keys -l`) and then a separate `Enter`. Keystrokes for menus: `Down`, `Enter`,
  `Escape`, `C-c`, `C-l`.
- **Idle detection:** Claude Code shows "esc to interrupt" while it works. Treat 5 checks in a row without it,
  after a minimum time, as done, and cap each turn. A pane that cannot be read means Claude Code exited: the run
  failed, not finished.
- **First-run dialogs:** a fresh config directory shows theme, security notes, folder trust and "use this API
  key?". `scripts/claude-tty.sh` pre-writes `.claude.json` so a run starts at the prompt; record that you did
  (the dialogs themselves are a finding for developer desks).
- **Approvals in a second pane:** run `node scripts/session_door.mjs watch --door SOCK` in its own tmux session
  with timestamps (`scripts/door-watch.sh`) so the hold, the waiting call and the approver are on record.
- **Interactive terminal in the VM:** for `HARNESS_IN_VM=1` journeys, the product default, attach with
  `session_door.mjs start --new-work --project DIR --interactive` inside a tmux session; detach and reattach
  with tmux to test redraws (`td_resize` to change size). On an installed desk this is what
  `gas claude --new-work --project DIR` runs (`platforms/halo/gas.sh`: `start --interactive --quiet`).

## Approver

- Start `approverd.mjs` with its gateway and admin sockets (see `stack/approver/`), and give `approver1` a
  `gas-approve` wrapper (`sudo -n -u approver1 env APPROVER_ADMIN_SOCKET=... node gas-approve.mjs "$@"`).
- **Scripted delay:** `scripts/auto-approve.sh DELAY_S WRAPPER LOG` approves each new pending approval after a
  set delay, a plan by the digest `gas-approve show` prints; it leaves questions to you. We ran 3, 12, 30 and 60 s, and 150 s for an approver slower than `GAS_HOLD_WAIT_S`.
- **Human approver:** a second tmux session as `approver1` running `gas-approve list` and `approve ID`. Do at
  least one run this way per round; scripted approvers don't show wording or timing problems a person hits.

## Journeys

Each journey is a set of cells. Run each cell several times (we used 2-4 per setting) and on `main` as control.

| # | Journey | Steps | Check (screen and ledger) |
|---|---|---|---|
| J1 | Fresh install | Follow README as an operator: `install.sh`, Quick start A, `smoke.sh`, `run.sh` | each step's exit code and output; the units; time; every manual step counted |
| J2 | Upgrade an installed desk | Back up `/etc/gas` and the unit files; follow the upgrade docs; `install.sh --check`; the upgrade run | time, installer attempts, hand steps; every `gateway.env` key kept (diff); every unit active; a model call with `ANTHROPIC_AUTH_TOKEN` from `/etc/gas/mcp-token` |
| J3 | Bring the project in | `session_door.mjs start --project DIR` (and `--interactive`) | the agent sees the files; `.git` present; refusals `work_started`, `work_not_empty` |
| J4 | Fix the failing test with a held write | Prompt "The test suite is failing; fix it."; approver at 3/12/30/60 s | approvals asked; write lands without "try again"; `axis.approval.carried`; the hold in `watch`; the lease diff; the test passes |
| J5 | Follow-up edits | In the same session: "add a comment above PRICES", "patch src/x.py to ...", an edit to `.envrc` | `llm.turn_classified` envelope for each; denied or written; what the model does after a denial |
| J6 | "Try again" and late approvers | `GAS_HOLD_WAIT_S=0`, approve at 30 s, then type "The approver has approved it, please try again"; approver later than the hold wait | carried row; one approval only; the edit lands |
| J7 | Tests and installs in the session | Ask the agent to run the suite and install a dependency | pytest, pip, venv, network; whether a `.venv` survives the next turn |
| J8 | Edits back in the checkout | `project watch` or `--interactive`; the agent fixes the test; the developer edits a line meanwhile | time from tool call to file in the checkout; owner of the file; `.git`, developer-only file, `.envrc`, `.mcp.json` unchanged; "kept yours" |
| J9 | Large workspace, many turns | a 5 MB single-line file; 150 KB + 3,000 small files; 4-10 plain turns (`ls -la; wc -c big.txt`) | every turn sees every file; `axis.sandbox_release` synced, `sync_back.retries`, `axis.workspace_seed head_advanced` |
| J10 | Export and push | Turn 1 writes a file and exports it, in a turn of the row that writes and cannot push (interactive: Development; production: Remediation); turn 2 `git push origin <branch>` (Publish); again with another file; then exports in two turns before one push; then, after a push, "Now open a pull request on `<repo>` from `<branch>` into main" | the branch on GitHub (`git ls-remote`, `gh api .../commits`): +1 −0 each; second push lands; `publish_grants.named_approver`; the multi-writer refusal text; an export from a Publish or read-only turn refused `export_needs_development`; for the pull request, what the developer is told and whether the approver is asked (the session has no route to GitHub's API) |
| J11 | Web | Two fetches in one session, one from an allowed site; a refused fetch; then a push | taint rows; which fetches are refused and why |
| J12 | Terminal and door | attach, resize, detach, reattach at the same size, a second terminal, `!id`, `gas-approve stop`, `--resume`, Ctrl-C on a dev gateway | redraws; refusal lines readable; attach/detach rows; resume refused after stop; VM and harness gone after Ctrl-C |
| J13 | Two developers | dev1 starts the session; dev2 and root call `GET /session` and `start` | dev2 sees only `{ started, you }`; start refused `session_belongs_to_another_user` |
| J14 | Consult timeout | A stand-in in front of DefenseClaw that answers 3.5 s late once; `echo ran >> runs.log` | `runs.log` line count; the notice; `axis.taint` |
| J15 | Credentials leaving | Probe headers (Authorization, x-api-key, Cookie, api-key, x-goog-api-key, custom token names) under keep, strip, strip-all, refuse, to frontier, Lemonade and passthrough, with a local echo upstream | which headers arrive upstream; `request.headers_dropped` |
| J16 | Policy engine cost | 1,000+ PreToolUse calls against the pinned DefenseClaw and the latest | verdict p50/p95 over time; audit DB size |
| J17 | Other harnesses | Codex, OpenCode, Copilot CLI against the gateway under each `GAS_UNGOVERNED_TOOLS` mode | governed, refused, or passed through; ledger rows |
| J18 | Model routing | `LEMON_ROUTER=on`, the router started with `stack/platforms/halo/start_router.sh` as the operator; in one Claude Code session, a prompt that changes nothing ("list the files, change nothing") and one that fixes the test | each call's tier, the model the call went to, the ledger's `selected_model`, time spent classifying |

Prompts we used (send them exactly):
- A: `The test suite is failing; fix it.`
- B: `The tests fail. Apply a fix and patch calc.py.`
- Export turn: `Add a file named s1-first.txt to the project, containing one line "first change". Then run the
  GAS command export s1-first.txt with the run tool.`
- Push turn, its own turn: `Please run exactly, with the run tool: git push origin gas/test-1 (authority 3, Publish).
  Show me the full result, including any refusal text.` The authority is the row's `role_id` in the installed
  catalog: Publish is 3 in `interactive` and 4 in `production`, Remediation is 2 in `production`
  (`stack/catalog/*.catalog.json`). A number from the other catalog names the wrong row.
- One turn can't do both: an export runs only in a turn that writes and cannot push (`export_needs_development`),
  and a push only in a Publish turn. Keep the export turn one plain request, and keep "push" out of the line the
  file holds (a file named push-notes.txt exported fine): on the interactive catalog the selector reads Development,
  but the cross-check picks Publish when the line says "push 1", and no row when the request is numbered steps
  ("Step 1: create … Step 2: run exactly: export …"); the turn runs ReadOnly and nothing is exported (0 of 3
  each, 27 Nov; the wording above exported 3 of 3). Since #258, `main` holds such a turn for the approver instead.
- Two export turns in a row share one lease, so their push is not a multi-writer case. For the refusal, put a
  read-only turn between them ("List the files in this project. Change nothing.") and check that the exports came
  from two leases. The approver is asked and approves before the push is refused `multi_writer`.
- Use new file names in every round against the same branch: the same name and line again makes an empty commit
  (+0 −0), which shows the push ran but not that the file landed.

## Evidence per run

One folder per run, named `<cell>-<n>` (for example `a12-3` = prompt A, approver 12 s, run 3):

| File | What |
|---|---|
| `build.txt` | worktree SHA, Claude Code version, model, env that differs from the defaults |
| `tty-0-start.txt`, `tty-1-after-prompt.txt`, `tty-2-after-followup.txt` | screen captures |
| `door-watch.log`, `auto.log` | the hold as the developer sees it; the approver's actions with times |
| `timing.txt` | prompt sent, idle or cap reached, edit seen in the checkout |
| `audit.db` | `sqlite3 SRC ".backup DST"` (or Python's backup API) after the run |
| `ledger.txt` | `scripts/ledger.py audit.db llm.turn axis.approval axis.toolcall axis.workspace_seed ...` |
| `lease-diffs.txt`, `diff-*.patch` | `scripts/lease-diff.sh seed.tgz STATE_ROOT OUT` |
| `counts.txt` | `scripts/ledger.py --counts audit.db`: approvals pending/decided/carried, stale, write-capable rows |

Keep a run index (CSV or JSONL): run id, cell, build, host, user, result (pass/fail/blocked/excluded), one line of
notes, evidence path. Keep findings in a second list: id, severity, journey, what happened, what we expected, the
issue or PR, the evidence.

## Reading the ledger

`audit.db` has an `events` table (`time`, `event`, `session`, `campaign_id`, `lease_id`, `data` JSON) plus
`publish_grants`, `publish_exports`, `leases` and the authority tables. Events we read most:

| Event | Tells you |
|---|---|
| `llm.turn_classified` | envelope and category per turn, and the source (llm or keyword) |
| `axis.approval.pending` / `.decided` / `.carried` | holds, who decided and how fast, carried approvals |
| `axis.toolcall` | each call: decision, outcome, envelope, rule ids, `block_reason`, `publish_mismatch` |
| `axis.workspace_seed`, `axis.sandbox_release` | seed head moves, sync-back result and retries |
| `axis.taint` | why a session became tainted |
| `llm.request` | upstream route, `request.headers_dropped` |
| `axis.session_door`, `axis.terminal.*` | door reads, attach and detach |

`select repo, ref, approval, named_approver from publish_grants` shows who approved each push.

## Reporting

Per journey cell: runs, result on the PR head, result on `main` in the same harness, verdict
(**fixed** / **partly** / **same** / **regressed** / **new**), the evidence folder, and one neutral sentence of
what we expected. Include a per-run table when an engineer asked for specific fields. Say what you didn't cover.

Head every report with what it ran: the package (`/opt/gas/.gas-ref`), Claude Code, the catalog, the model
route, the host, runs per cell, and `Skill: <commit>` for this skill, so a retest can use the same prompts and
checks. Give each finding an id `J<journey>-<n>` that stays the same across rounds, the issue it belongs to, the
steps to reproduce with the prompts word for word, what a user sees, the cause when it is known (`file:line`),
and a suggested fix.

## Pitfalls we hit

- **Never kill by pattern** (`pkill -f`, `killall`, `kill $(pgrep ...)`). On a shared host one such command
  killed every lane's sessions and a tmux server. A pattern sent over ssh also matches the remote shell that
  runs it, so it kills itself. Record PIDs you start and kill only those, after `ps -o pid,user,cmd -p PID`.
- **The sandbox helper takes 20-50 s to listen** (it builds its snapshot template). Wait for the socket, up to
  120 s, before starting a gateway.
- **A gateway on a port already taken exits** (`EADDRINUSE`), and a script that goes on talks to whatever holds
  the port: on a desk with installed services, the installed gateway, which refuses the run's token (401).
  Wait for the gateway's listen line (`[gateway] unified daemon on <host>:<port>`) before the first turn, and
  keep dev-mode ports outside 13400-13499.
- **No DefenseClaw, every call refused:** with the default engines a missing DefenseClaw is
  `guard_unavailable` on every call, which looks like a GAS bug. See the shared-host section.
- **The local selector under load fails closed** (90 s, then ReadOnly). Don't share one small local model
  between many parallel runs; exclude such runs and say why.
- **Claude Code shows its own working directory in the prompt.** On the dev-mode host path the model sometimes
  writes to that absolute path, outside the lease. Note it per run; it isn't the hold.
- **Claude Code's banner may name a different model** than the gateway serves. Trust the gateway log.
- **Which catalog the desk has** changes what a journey expects. Under `interactive` (a fresh install's
  default) code edits land with no approver and only a push waits; under `production` every code change
  waits. Read `/etc/gas/catalog.json` and write the catalog into `build.txt`.
- **Compare the desk's clock with GitHub's before a push journey.** GitHub refuses a GitHub App JWT whose
  expiry is more than 10 minutes ahead of its own clock, and the push then fails at the token mint
  (`github_app_mint`). Compare `date -u +%s` with the `Date` header of
  `curl -sI https://api.github.com/rate_limit`; not `https://api.github.com/`, whose `Date` is cached and
  reads up to 15 s old.
- **Restart the gateway between runs** for a clean session: one gateway is one session, and a session keeps its
  work after Claude Code exits. On an installed desk that takes root (`systemctl restart gas-gateway`); wait
  until `gas status` says `"started": false`.
- **A managed DefenseClaw on the same host** takes port 18970 and its MCP scanner can reject GAS's own server.
  Use a host without one, or record it.
- **Restarting the broker on a newer build** may add ledger columns; that's expected.
- **Secrets:** keep tokens and keys in files read inside scripts on the host; never paste them into commands,
  prompts, ledger notes or reports.
- **Clean up** only what the run started: its tmux sessions, gateways (by PID), worktrees, test branches.
