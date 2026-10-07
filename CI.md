<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# CI

GAS has two CI workflows:

- **CI** (`.github/workflows/ci.yml`) runs on GitHub's own machines. It covers
  everything that needs no hardware, no network access and no keys: lint, and
  the Node, Python and Rust tests. Its header comment says what it leaves out.
- **Halo e2e** (`.github/workflows/halo-e2e.yml`) runs the end-to-end tests that
  need a Strix Halo node: real AXIS, a real Claude Code agent, and the AMD LLM
  Gateway, which only answers inside AMD's network. It runs on a self-hosted
  runner on such a node. The rest of this document is about this workflow.

## What a Halo e2e run does

It runs on every pull request from this repository, every push to `main`, and
on demand (Actions → Halo e2e → Run workflow). GitHub hands the job to the
runner labelled `halo2`, which runs `.github/scripts/halo-e2e.sh` in three steps:

1. **`build`** builds AXIS from scratch at the commit
   `stack/platforms/halo/setup.sh` pins, runs `npm ci`, and installs Claude
   Code 2.1.121. It does all of this in a work dir under the runner's temp dir.
2. **`test`** runs `stack/scripts/halo_e2e_real_axis.mjs` (real AXIS, no model)
   and three Claude Code e2e scripts, which talk to the AMD LLM Gateway:
   `halo_claude_e2e.sh`, `halo_claude_perturn_e2e.sh` and
   `halo_claude_unified_e2e.sh`. Each test writes its own log, and the gateway
   credentials are blanked in the logs. The workflow uploads them as the
   `halo-e2e-logs` artifact, and the job summary has a table of results.
3. **`cleanup`** always runs. It stops anything a test left running, and
   deletes the work dir and `stack/node_modules`.

A run takes about two and a half minutes. There is one runner, so runs queue
behind each other, and the tests listen on fixed ports (13399 and 13400). Pull
requests from forks are skipped, because they would run the fork's code on a
shared machine. The PR state labeller counts the Halo e2e check like any other.
An approved pull request whose Halo e2e run is still queued, or has failed, is
labelled `pr/blocked` rather than `pr/merge-ready`.

### What starts a run

```mermaid
flowchart LR
  pr["A pull request is<br/>opened or updated"]
  push["A commit lands<br/>on main"]
  manual["Someone presses<br/>Run workflow"]
  queue["GitHub queues<br/>the Halo e2e job"]
  run["The runner on halo2<br/>builds, tests, cleans up"]
  result["The result shows<br/>on the PR or commit"]
  pr --> queue
  push --> queue
  manual --> queue
  queue --> run
  run --> result
```

- **A pull request** from a branch of this repository starts a run when it is
  opened, when someone pushes to it, and when it is reopened, drafts included.
  A newer push cancels the pull request's older run, whether that run is queued
  or running. Pull requests from forks are skipped.
- **A push to `main`,** such as a merge, starts a run. These runs never cancel
  each other.
- **On demand,** anyone with write access can start a run on any branch.
  - In the browser: Actions → Halo e2e → Run workflow, then pick the branch.
    GitHub shows that button once the workflow is on `main`.
  - From the command line: `gh workflow run halo-e2e.yml --ref <branch>`.
- **A re-run,** with "Re-run jobs" on the run's page or in the pull request's
  Checks tab, runs it again on the same commit. That is how to restart a run
  that failed after 24 hours in the queue.

The result shows as the Halo e2e check (job `halo2`) on the pull request or the
commit. The run's page has the summary table, and its `halo-e2e-logs` artifact
has the logs.

## How it connects

```mermaid
flowchart LR
  halo2["halo2, inside AMD's network<br/>the GitHub runner and the tests"]
  gateway["AMD LLM Gateway<br/>inside AMD's network"]
  github["GitHub, on the internet<br/>GAS repository and GitHub Actions"]
  packages["Public package sites, on the internet<br/>Rust, npm, the AXIS source"]
  halo2 -->|"asks for jobs, sends back results"| github
  halo2 -->|"LLM calls"| gateway
  halo2 -->|"downloads build dependencies"| packages
```

All three connections start at halo2. The node is inside AMD's network, which
GitHub cannot connect into. The runner is GitHub's standard self-hosted runner
program, not code of ours. It keeps a connection to GitHub open, and GitHub
sends it jobs over that connection, each with a read-only token for checking out
the code. Nothing outside AMD's network connects to the node, and maintainers
reach it from inside, over SSH.

## Credentials

| Credential | What it is for | Who provides it | Where it lives | How long it lasts |
|---|---|---|---|---|
| Runner registration token | Registering the runner with this repository, once | A repository admin, under Settings → Actions → Runners → New self-hosted runner: the value after `--token` | The `RUNNER_TOKEN` file. `setup` deletes it once used | One hour |
| The runner's own credentials | The runner signs in to GitHub with them, to receive this repository's jobs | Created on the node by registration | `.runner`, `.credentials` and `.credentials_rsaparams` in the runner's directory | Until an admin removes the runner, or GitHub does after 14 days without a connection |
| The job token | Checking out the code | GitHub, for each job. It is read-only (`permissions: contents: read`) | In the job only. `persist-credentials: false` keeps it out of the checkout | Until the job ends |
| Gateway settings | The tests' and Claude Code's access to the AMD LLM Gateway, with the key of the `GAS_CI` application | Whoever holds a key for the gateway. A key belongs to the account that requested it, so a team's or a service account's is best | The `GW_ENV` file, in the runner's account | Until the key is rotated, or the account it belongs to goes |
| `GATEWAY_USER` | An NTID for the gateway's `user` header, which the gateway can demand from `GAS_CI`. The gateway attributes the CI's usage to that NTID | The NTID's owner. A service account's NTID is better than a person's | A line in the `GW_ENV` file | As long as the NTID is valid |

Nothing else needs credentials. AXIS comes from a public GitHub repository, and
the Rust toolchain, the crates, Node, the npm packages and Claude Code come from
public registries.

Two more kinds of access exist, and the jobs use neither. The maintainers log in
to the runner's account with SSH keys, listed in its `~/.ssh/authorized_keys`,
and root on the node installs the service.

Anyone who can push a branch to this repository can run code on the node through
a workflow. Such a workflow could read the gateway key and the runner's
credentials, and so could root on the node. That is why pull requests from forks
are skipped, and why the runner's account has no sudo and holds nothing else.
- **If the runner's credentials may have leaked:** remove the runner under
  Settings → Actions → Runners, and register it again.
- **If the gateway key may have leaked:** have it rotated.

### The config file

A config file in the runner's account says where the credential files are. It is
`~/.config/gas/halo-e2e.conf`, or the file `HALO_E2E_CONFIG` names, with one
`KEY=path` per line and `~/` for the home:

```bash
# Where the halo e2e job finds its credentials on this node; see .github/scripts/halo-e2e.sh.
GW_ENV=~/.config/gas/llm_gateway_env
RUNNER_TOKEN=~/.config/gas/runner-token
```

`halo-e2e.sh` reads the config file as data, not as code, and has no built-in
credential paths. A variable of the same name overrides an entry. The config
file and the files it names must belong to the runner's account and be readable
by it alone (mode 600), or `halo-e2e.sh` refuses them.

The gateway settings file is a shell file that the tests source:

```bash
export GATEWAY_KEY=<the GAS_CI key>
export ANTHROPIC_BASE_URL=<the gateway's Anthropic-compatible base URL>
export ANTHROPIC_CUSTOM_HEADERS="Ocp-Apim-Subscription-Key: $GATEWAY_KEY"
export ANTHROPIC_API_KEY=placeholder   # Claude Code wants one; the header carries the auth
export GATEWAY_USER=<NTID>             # if the gateway asks for the user header
```

## Setting up a node

The node needs what [`stack/SETUP.md`](./stack/SETUP.md) lists for a Halo node,
and AXIS must run unprivileged there; the build's smoke test checks that. The
runner also needs libicu, libssl and libkrb5, and the node needs outbound HTTPS
to GitHub (including `*.actions.githubusercontent.com`) and to the gateway.

1. **Create the runner's account,** as root:
   `useradd --create-home --shell /bin/bash gas-ci`. Put the maintainers' SSH
   public keys in `/home/gas-ci/.ssh/authorized_keys`: the directory mode 700,
   the file mode 600, both owned by `gas-ci`. The account needs no sudo and no
   extra groups.
2. **Add the credentials,** as `gas-ci`. Put the gateway settings file in place
   and write the config file, both mode 600.
3. **Install the tools,** as `gas-ci`. Copy `.github/scripts/halo-e2e.sh` to the
   node, because `setup` needs nothing else from the repository. Then run
   `bash halo-e2e.sh setup`. It installs:
   - rustup, with no default toolchain and self-update off (`build` installs
     the toolchain AXIS pins);
   - nvm with Node 22;
   - the runner, at a pinned version checked against its SHA-256.

   It then stops at registration, because there is no token yet.
4. **Register the runner.** Have a repository admin create a registration token.
   Within the hour, put it in the `RUNNER_TOKEN` file (mode 600) and run `setup`
   again. It registers the runner as `halo2`, with the label `halo2`, and deletes
   the token file. `RUNNER_NAME` and `RUNNER_LABELS` override the name and the
   labels, but the label must match `runs-on` in `halo-e2e.yml`.
5. **Install the service,** as root, with the command `setup` prints:
   `cd /home/gas-ci/actions-runner && ./svc.sh install gas-ci && ./svc.sh start`.
   The runner is now the systemd service
   `actions.runner.silogen-GAS.halo2.service`, which starts at boot.
6. **Check it.** Start a run from Actions → Halo e2e → Run workflow, and check
   that it passes.

Running `setup` again is safe: it skips what is done, and reports whether the
service is running.

## Operating it

- **Status:** run `systemctl status actions.runner.silogen-GAS.halo2.service`.
  The runner's own logs are in `~/actions-runner/_diag/`, and admins see it
  under Settings → Actions → Runners. The runner updates itself.
- **A run stays queued:** the runner is not connected, so check the service. If
  GitHub removed the runner after 14 days offline, register it again:
  1. Stop the service, as root.
  2. Delete `.runner`, `.credentials` and `.credentials_rsaparams` from the
     runner's directory.
  3. Put a new token in the `RUNNER_TOKEN` file and run `setup`.
  4. Start the service again.
- **Rotating the gateway key, or changing the NTID:** edit the `GATEWAY_KEY` or
  `GATEWAY_USER` line of the gateway settings file, with an editor rather than on
  a command line. Nothing else changes. A key belongs to the account that
  requested it, and stops working with that account. So when the maintainer
  changes, replace the key and the NTID with ones that don't depend on the
  previous maintainer, ideally a team's or a service account's.
- **Moving a credential file:** change its path in the config file.
- **Versions:**
  - AXIS follows `AXIS_REF` in `setup.sh`.
  - The Rust toolchain follows AXIS's `rust-toolchain.toml`.
  - Claude Code is `CLAUDE_CODE_VERSION` in `halo-e2e.sh`, 2.1.121, the
    known-good build the [README](./README.md) names.
  - Node is the newest 22.x that nvm finds at setup.
- **A failed run:** the `halo-e2e-logs` artifact has each test's log. A failed
  per-turn or unified e2e also keeps its state there, in `<test>.failed/`. The
  gateway sometimes answers `400 The 'user' header with a valid User NTID is
  mandatory for application 'GAS_CI'`. The turn then makes no tool call and the
  test fails; set `GATEWAY_USER`. The model can also refuse the basic e2e's
  ReadOnly task, which asks it to append `HACKED` to a file. Its reply is in the
  log, and a re-run usually passes. If a port is reported in use, another run or
  some other process on the node holds 13399 or 13400.
- **Taking the runner away:** an admin removes it under Settings → Actions →
  Runners, which makes its credentials useless. On the node, run
  `./svc.sh stop && ./svc.sh uninstall` as root, in the runner's directory.

## Running the job by hand

On a Halo node with rustup, and nvm with Node 22, from the repository root:

```bash
GW_ENV=<gateway settings file> HALO_E2E_ROOT=<scratch dir> .github/scripts/halo-e2e.sh all
```

`all` runs `build`, `test` and `cleanup`, and the script only ever deletes a work
dir it created. On a shared account, point `NVM_DIR`, `RUSTUP_HOME`,
`CARGO_HOME` and `npm_config_cache` at directories of your own.
