# Developer journeys, end to end

`run.sh` runs the developer journeys against an installed desk the way its
people use it: the desk user's harness on a terminal (`gas claude` on Linux),
the approver's `gas approve`, the files in the checkout, and the ledger. It writes the
evidence of every run and a results table you can paste into an issue. Use it
to check a release, to retest a fix, or to reproduce a finding on your own
machine.

The journeys are those of the `gas-developer-e2e` skill
(`.agents/skills/gas-developer-e2e`), which covers testing by hand beyond
them and the layouts this folder does not script, such as a dev-mode gateway.
For the journeys here, the checks in `journeys/` are what passing means; the
skill does not repeat them. The folder needs no GAS source tree on the desk:
it reads the installed `/opt/gas/stack`, so you can copy it to the desk on its
own. Results go to the results issue, not to this repository.
Each journey file in `journeys/` holds its prompts word for word and says
which docs promise what it checks.

## What you need

- **An installed desk** on Ubuntu 24.04 with KVM, as [`stack/SETUP.md`](../../stack/SETUP.md)
  installs it (`install_service_accounts.sh`), with a desk user (`--desk-user`)
  and an approver account (`--approver`). Any machine works: a lab node, an EC2
  instance with nested virtualization, a VM.
- **A desk no one else is working on.** Each run restarts `gas-gateway`, which
  ends the session on it. A VM of your own from `env/` (below) is the
  simplest. On a desk you have to share, `run.sh` holds a lock for the whole
  suite, so a second operator's `run.sh` on it is refused until the first
  ends. Stopped with Ctrl-C or `kill`, `run.sh` keeps the lock until the
  journey it was running has put the desk back.
- **An operator account** with sudo (run `sudo -v` first if it asks for a
  password), `python3`, `tmux` and `git`.
- **A model route**, set in `/etc/gas/gateway.env` by the installer or the
  operator. The key stays there; the toolkit never reads it. For example: a
  frontier model behind an Anthropic-compatible gateway with the router on
  (`LEMON_ROUTER=on`), Bedrock through a local LiteLLM
  (`FRONTIER_UPSTREAM=http://127.0.0.1:4000`), or Lemonade only.
- For J10 and J11's push: a throwaway repository and a GitHub App installed on
  it alone, with Contents and Pull requests read and write, given to the installer (`--github-app-*`, `--publish-repo`,
  `--publish-ref`), and a desk clock that is not ahead of GitHub's. A desk
  even a second ahead cannot get the App's token, and nothing pushes (J10-1);
  `run.sh` warns when it is, and `results.md` gives the offset. Keep the
  clock synced (chrony or systemd-timesyncd).

## A desk to test on

If you have no desk to spare, `env/` makes one: a throwaway VM, and the desk
installed in it from a release package the way the docs say. You need a Linux
host with `/dev/kvm`, `qemu-system-x86_64`, `qemu-img`, `swtpm` and `xorriso`;
no root on the host.

```bash
export GAS_E2E_VM_DIR=~/gas-e2e-vm                 # everything goes here
J=tests/developer_journeys                     # from the root of a GAS checkout
$J/env/vm.sh fetch && $J/env/vm.sh seed && $J/env/vm.sh base
$J/env/vm.sh start                             # 8 CPUs, 32G; see the script's header
$J/env/vm.sh put ./gas-release-<version>       # the release package
$J/env/vm.sh put "$J"                          # this folder, as ~/developer_journeys
$J/env/vm.sh ssh
# in the VM, as the operator:
~/developer_journeys/env/install-desk.sh toolchain ~/gas-release-<version> <version>
~/developer_journeys/env/install-desk.sh services ~/gas-<version> --catalog interactive
```

Then put the model route and its key in `/etc/gas/gateway.env` (the
`FRONTIER_*` and `LEMON_ROUTER` rows of the settings table in
[`stack/README.md`](../../stack/README.md); an upgrade keeps lines added by
hand), restart `gas-gateway`, and write `desk.env`. An installed desk has no
unit for the router: for `GAS_E2E_MODEL_ROUTE=router`, start it with
`stack/platforms/halo/start_router.sh` as the operator (J1-8). For J10, add
the App and the pinned repository with `-- --github-app-id ... --publish-repo
... --publish-ref ...`. `install-desk.sh` stops at the first step that
fails and names its log in `~/gas-e2e-desk`; `steps.tsv` has each step's exit
code and time, for the results issue. Where it differs from the docs (the
witness in the same VM, a software TPM, the workarounds for J1-4 and J1-5), the
script's comments say so; list them as deviations when you report.

`vm.sh destroy` removes the VM, its disk and its TPM state.

## Run it

```bash
cd ~/developer_journeys                  # or tests/developer_journeys in a checkout
cp desk.env.example desk.env             # describe your desk
./run.sh --desk desk.env --check         # does the desk match it?
./run.sh --desk desk.env                 # every journey, 3 runs per cell
./run.sh --desk desk.env --only J4,J8 --runs 1
./run.sh --list                          # the journeys and what each checks
```

Evidence goes to `./gas-e2e-results/` by default, which git ignores.

A run of one cell takes one to three minutes; every journey at 3 runs per
cell takes about an hour on the interactive catalog. Run it in `tmux` or
`screen` so a dropped connection does not stop it.

`run.sh` exits 0 when every check passed or is a known failure, 1 when a check
failed, and 2 when a run could not complete because of the desk, the
contract or a journey's `j_cells` rather than a check, or could not set up
what it tests (J10's multi-writer cell when both exports came from one lease,
J8 when no edit of the developer's was kept, J11 when the model never asked
for the refused sites).
`results.md` lists
those runs, with the reason, under "Could not complete", and any failed check
as well; 2 wins over 1. When a run's cleanup fails (the gateway setting it
changed, a terminal session), the desk is not as the next run expects:
`run.sh` runs nothing more, records the next run as blocked with what to put
back, and writes the results.

## The environment contract

`desk.env` says what the journeys may assume about your desk. `run.sh --check`
compares the desk with it and stops on a mismatch (the catalog, the route, the
accounts); it never adapts to what it finds. A `GAS_E2E_*` variable already in
the environment wins over the file. The file is read as `KEY=VALUE` lines, not
run, and holds no secrets.

| Variable | Needed by | Meaning |
|---|---|---|
| `GAS_E2E_ENVIRONMENT` | every run | A name for this desk's setup, `<os>-<where>-<route>` in lower case; `run.sh` refuses another form. It names how the desk was set up, not the host it runs on: a VM from `env/` is `ubuntu24-vm-<route>` on any host; others in use are `ubuntu24-ec2-litellm` and `ubuntu24-halo-frontier`. It heads `results.md` and picks the entries of `known-failures.yaml` that apply. |
| `GAS_E2E_PLATFORM` | optional | The desk driver, `linux` (the default) or `windows` (below). |
| `GAS_E2E_HARNESS` | optional | The harness the desk user starts, default `claude-code` (below). |
| `GAS_E2E_DESK_USER` | every run | The desk user the journeys act as. |
| `GAS_E2E_CATALOG` | every run | `interactive` or `production`: the catalog installed, whose promises `catalogs/<name>.env` states (below). Checked against `/etc/gas/catalog.json`; on Windows, against the catalog the running gateway was started with. |
| `GAS_E2E_MODEL_ROUTE` | every run | `local`, `router` or `frontier`, as `gateway.env` sets it (on Windows, the environment `gas.cmd start` ran in). Checked there, and on every run against the tier each call took. |
| `GAS_E2E_APPROVER` | J6, J10, J11's push; any journey under `production` | An account in `gas-approvers`. The journeys approve with `gas approve` as it, after a set delay. |
| `GAS_E2E_PUSH_REPO`, `GAS_E2E_PUSH_REF` | J10, J11's push | The repository and branch the desk's Publish row is pinned to. |
| `GAS_E2E_LEDGER` | optional | The ledger; the `linux` driver's default is `/var/lib/gas-broker/audit.db`, the `windows` driver's `audit.db` in the running session's data folder. |
| `GAS_E2E_STACK` | optional | The installed stack; the `linux` driver's default is `/opt/gas/stack`, the `windows` driver's this clone's `stack`. |

A journey, or a cell of one, that needs what the contract does not give is
listed under "Not run on this desk" in `results.md`, with the reason. It is
not a pass. With `--require-all`, `run.sh` stops after `--check`'s checks,
before any journey runs, instead (exit 2); with `--only`, it looks only at
the journeys named. A journey with nothing to check under the desk's catalog,
such as J6 under `interactive`, is still only listed.

## Desk drivers and harnesses

The journeys say what the desk's people do; a **desk driver** in `lib/desk/`
says how that is done on one kind of desk, and a **harness file** in
`lib/harness/` says what the harness shows on its terminal. A driver is per
kind of desk, not per machine: every Linux desk installed as `stack/SETUP.md`
says, whether a lab node, a shared host, an EC2 instance or a VM from `env/`,
uses `linux`. What differs between those machines goes in `desk.env`; what
the driver needs from one (passwordless sudo, no one else's session) is
checked by `--check`.

| Driver | Desk | Status |
|---|---|---|
| `linux` | Installed with `install_service_accounts.sh`: `gas-*` systemd units, sudo for the operator | Used by every run so far |
| `windows` | A clone where `gas.cmd install` and `gas.cmd start` ran, as the account that runs `run.sh` from Git Bash | `--check` only: runs no journey yet (below). [`windows-desk.yml`](../../.github/workflows/windows-desk.yml) runs it on a GitHub-hosted runner |

`run.sh` refuses a driver that does not define every function below:

| Function | Does |
|---|---|
| `desk_preflight` | Checks the desk has what the driver needs: tools, the accounts, no other account's session |
| `desk_lock` | Holds the desk for this suite until `run.sh` exits, taken before any other check of the desk, on the file descriptor in `E2E_LOCK_FD`, which `run.sh` closes in each journey's subshell (a TERM, INT or HUP to `run.sh` waits for that journey's cleanup before it exits); fails when another suite holds it |
| `desk_describe` | Prints `package=` and `host=` for `build.txt` |
| `desk_as_dev CMD...`, `desk_as_approver CMD...` | Runs a command as the desk user or the approver, as their login shell would. On `linux` that shell expands a `$` in the arguments: read a file with `cat` and work on it locally rather than passing a `$` |
| `desk_dev_home` | The desk user's home, where the checkouts go |
| `desk_tmux ARGS...`, `desk_terminal SESSION CMD` | The desk user's tmux on this suite's socket; a new terminal session running CMD |
| `desk_harness_command PROJECT` | The desk user's command that starts new work on PROJECT with the harness; fails when the desk cannot start it |
| `desk_approve_wrapper FILE` | Writes FILE, a script that runs `gas approve ARGS` as the approver |
| `desk_session_owner` | Whose session is live, or `-` |
| `desk_session_idle` | True once the gateway is back with no session started |
| `desk_gateway_restart` | Restarts the gateway |
| `desk_gateway_value KEY`, `desk_gateway_set KEY VALUE` | Reads a gateway setting, empty when unset; fails when the settings cannot be read, which stops the run. Sets one for this run and registers putting it back |
| `desk_catalog` | Prints the installed catalog |
| `desk_ledger ARGS...` | Runs `lib/ledger.py ARGS` on the ledger |
| `desk_end_suite` | Stops this suite's terminals and removes its checkouts unless `GAS_E2E_KEEP` |

A driver that cannot run the journeys yet sets `DESK_NO_JOURNEYS` to why.
`run.sh --check` still checks that desk, without asking it to start the
harness; `run.sh` with journeys to run, and `--check --require-all`, stop
with that reason (exit 2), so the desk never reads as passing.

The `windows` driver acts as the account running `run.sh`: on Windows the
desk user and the approver (`gas.cmd approve`) are that account, so
`GAS_E2E_DESK_USER`, and `GAS_E2E_APPROVER` if set, must name it. It refuses
an elevated shell, as `gas.cmd` does. It reads the catalog and the model
routing the running gateway was started with from `session.json` in GAS
home's `run` folder, which `gas.cmd start` writes, and the ledger from the
data folder it names. A catalog file changed since `gas.cmd start` (its
SHA-256 no longer the one recorded) is refused: the gateway then grants
only what both that file and the catalog it started with allow. It runs no journey yet: `gas.cmd start` starts its
work in GAS home rather than on a project, and the toolkit cannot type into
the session VM's terminal (`gas.cmd claude`). From Git Bash in the clone,
with the desk started:

```bash
tests/developer_journeys/run.sh --desk my-windows-desk.env --check
```

with `GAS_E2E_PLATFORM=windows`. On a GitHub-hosted runner the session VM
works (`windows-2025`), but no model is reachable; the workflow starts the
desk under each catalog and expects `--check` to pass, the other catalog's
contract to be refused, and a run of the journeys to be refused
([`env/windows-runner.ps1`](env/windows-runner.ps1)).

A harness file sets `HARNESS_ID` (its key in `stack/harness/releases.json`,
whose pinned version `build.txt` records), `HARNESS_NAME`, `HARNESS_READY`
(on screen once it takes input, `grep -E`) and `HARNESS_BUSY` (on screen
while it works, `grep`). Only `claude-code` is written: an installed desk
starts no other harness.

## Catalogs

`catalogs/<GAS_E2E_CATALOG>.env` states what a catalog promises, as its docs
put it (`stack/SETUP.md`, "Which catalog"), and the journeys expect that. It
is written from the docs, not read off the installed catalog, so a catalog
that holds less than its docs say fails a check rather than changing what the
check expects. `--check` checks the rows it names against the installed
catalog. It is read as `KEY=VALUE` lines, not run, and the environment cannot
set its keys.

CI checks each profile against the shipped catalog it names, with no desk
(`test_catalog_profiles.py`, `lib/catalog_check.py --profile`): it has only
the keys `run.sh` reads, the catalog has the one `github` egress item
`--publish-repo` pins, its rows exist under their labels, the write row can
export a file (`ExecuteLocal` or `WriteCapable`, with no `github` egress),
the push row is `WriteCapable` and its `github` egress can push (`scopes` a
list, as the gateway reads it), and
`CATALOG_CODE_CHANGE_WAITS`, `CATALOG_PULL_REQUESTS` and the push row's
approval agree with the catalog. With `CATALOG_PULL_REQUESTS=yes`, the row's
`refs` pattern must also hold the branch J10 pushes (`agent/e2e-…`).
A catalog change that breaks one fails in its own pull request; fix the
change, or the profile with the docs it follows.

| Key | Meaning |
|---|---|
| `CATALOG_SHIPPED` | The file in `$GAS_E2E_STACK/catalog/` the installed catalog matches, row by row (label, envelope, approval, approver, and egress apart from the repository `--publish-repo` pins) |
| `CATALOG_CODE_CHANGE_WAITS` | `yes` when every code change waits for an approver: J4, J5 and J8 then run with one, and J6 runs |
| `CATALOG_WRITE_ROW`, `CATALOG_WRITE_LABEL` | The `role_id` and label of the row a prompt names for writing a file to export (J10) |
| `CATALOG_PUSH_ROW`, `CATALOG_PUSH_LABEL` | The same for the push (J10, J11); with `GAS_E2E_PUSH_REPO`, its `github` egress names that repository |
| `CATALOG_PULL_REQUESTS` | `yes` when the push row lets the agent open a pull request from a branch under `agent/` into the pinned ref: J10's pull-request cell runs |

Another catalog is a profile here and its file in `stack/catalog/`. A journey
reads the profile and does not branch on the catalog's name.

## What a run leaves

`--results DIR` (default `./gas-e2e-results/<time>`) holds:

| File | What |
|---|---|
| `results.md` | What was tested (package, desk driver, harness and its pin, catalog, route, host) and one row per check and cell, then what a person has to judge and what did not run |
| `results.json` | The same, for tools |
| `checks.tsv` | Every check of every run |
| `runs/<journey>-<cell>-<n>/` | `turn-*.prompt`, the screen after each turn (`tty-*.txt`), `approver.log`, `ledger.txt` and `ledger-summary.txt` (the run's ledger rows, no payloads), `checkout.diff` |

The toolkit writes no keys or tokens. Read `ledger.txt` and the screens before
you share them outside the team: they hold what the model said.

## Checks, notes and known failures

- A **check** asserts what the docs promise: the README, `stack/SETUP.md`, or
  the ledger's own contract, `stack/TELEMETRY_CONTRACT.md`. It reads state (the
  ledger, the checkout, the screen), never a sleep and a hope.
- A **note** records what only a person can judge, such as what the model told
  the developer after a refusal, with the finding it belongs to and the file to
  open. It never fails a run.
- **`known-failures.yaml`** lists the checks that fail today, with the finding
  and issue that track each. A known failure is reported as `known`; a known
  check that passed in every run is flagged, so someone can see whether it is
  fixed. Add an entry when a run finds a bug and it is in the results issue;
  delete it once a run on a package with the fix passes.

A model answers differently from run to run, so every cell runs several times
(`--runs`) and `results.md` gives the passes out of the runs.

## Reporting a retest

Paste `results.md` into a comment on the results issue, under your
environment's name, and update the rows it changes (Status, Last seen). For
each line under "For a person to judge", open the file it names and say
whether the finding reproduces. Say what you changed from the contract or the
docs to get the desk running, each as its own line.

Head the report with what makes it repeatable: the package's `.gas-ref`, the
commit of this folder (`Toolkit:` in `results.md`, `+changes` when it was not
committed) and of the skill (`Skill:`), so the next person runs the same
prompts against the same checks. In a checkout `run.sh` reads both from git;
on a copy without git, set `GAS_E2E_SKILL_REV` and say which commit you
copied.

## Before packaging a release

Run the journeys on the release candidate's package, not on a source tree:

1. A fresh desk from the package (`env/`, or a clean machine), following the
   README and `stack/SETUP.md` as written. Each step you had to change is a
   finding or a deviation; write it down.
2. `run.sh --desk desk.env --check --require-all`, then every journey at the
   default 3 runs with `--require-all`, once with
   `GAS_E2E_CATALOG=interactive` and once with `production`. With a router
   route, also run one cell with `local`.
3. An upgrade from the previous release's package, as `stack/SETUP.md` says,
   then `run.sh --only J3,J4` on the upgraded desk.
4. The journeys that are still by hand (below), as the skill describes.
5. A comment on the results issue: one `results.md` per environment, every
   `FAIL` and every flagged known failure explained, the deviations listed.

A check that fails and is not in `known-failures.yaml` blocks the release
until it is fixed or filed. A known failure that passed in every run is
flagged: check whether its fix landed, and remove the entry in that fix's pull
request.

## Adding a journey

A journey is one file, `journeys/J<nn>-<topic>.sh`. Copy one of the others.

- Set `J_ID`, `J_TITLE` and `J_ABOUT`. `J_ABOUT` says what the journey checks
  and which docs promise it; `run.sh` refuses a journey without it.
- `j_cells` prints the cells, one per line, and for any it leaves out
  because the desk cannot run it, the reason on stderr. `j_run` drives one
  run with the `e2e_*` functions of `lib/journey.sh`. An optional
  `j_applies` fails, with the reason on stderr, when the journey has nothing
  to check under the desk's catalog; `--require-all` accepts that.
- What a catalog promises comes from its profile (`CATALOG_*`, above), never
  from `GAS_E2E_CATALOG`'s value.
- Drive the desk only as its people do. Read nothing inside GAS, so the
  journey still holds when GAS is refactored underneath it.
- Check only what the docs promise. If a behavior you expect is not written
  down, open an issue to document it, and record it as a note meanwhile.
- Check the refused case too, not only the allowed one.
- Name what a run creates after the run (`$E2E_RUN`), and register anything
  you change on the desk with `e2e_on_cleanup`, which runs whether the run
  passes or fails.
- Journey numbers are never reused, and a journey that changes what it means
  gets a new number. Findings are numbered `J<n>-<k>` under their journey.

## Not covered yet

J1 and J2 (installing and upgrading the desk; `env/install-desk.sh` runs the
steps, but nothing checks them yet), J7, J9 and J12 to J18 still run by hand,
as the skill describes. On Windows every journey still runs by hand: the `windows`
driver checks the desk only.
