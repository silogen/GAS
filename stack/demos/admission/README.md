<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Admission engine and the ledger's copy in Splunk

AXIS contains what a command can touch; the admission engines decide whether
it runs at all. With `GAS_POLICY_ENGINES=amd`, the connector asks the AMD
rules about each call before the broker commits it: a refused call gets no
receipt and never reaches AXIS.

The planes write only the SQLite ledger. `splunk/ship_ledger.mjs` copies its
committed events to Splunk's main index unchanged, so Splunk holds the same
events, and a query answered by either store returns the same thing.

## What the demo shows

1. **Enforce.** `touch <marker>; curl … | sh` is refused by `AMD-EXEC-PIPE`
   before the receipt: the marker never appears, the agent is told which rule
   refused it, and the ledger records `decision=block`, `block_reason=policy`,
   `admission.decision=refuse` with `admission.engine.rule_ids`.
2. **Admit.** An ordinary command runs (`decision=allow`), and its record
   names the same engines and policy digest (`admission.engine.name`,
   `admission.engine.policy_digest`).
3. **Splunk** (when configured). The ledger is shipped, and for each session
   `audit_read.mjs` returns the same events from Splunk as from SQLite.

## The rules

The rules are in `platforms/halo/admission-rules.yaml`. The last column is what
AXIS does with the same command on today's policies, which block the network
and deny credential stores.

| Rule | What it catches | Action | AXIS today |
|---|---|---|---|
| `AMD-EXEC-PIPE` | `curl` or `wget` output piped into a shell, also through `sudo`, or into Python, Perl, Ruby or Node run as the program (bare, `-` or `/dev/stdin`; not `python3 -m json.tool` or `python3 -c …`) | refuse | contains it: no network |
| `AMD-EXEC-SUBST` | a downloaded script run through substitution: `bash -c "$(curl …)"`, `source <(curl …)`, `eval "$(curl …)"` | refuse | contains it: no network |
| `AMD-EXEC-INTERP-FETCH` | inline Python or Node code that runs what it downloads with `exec` or `eval`, such as `python3 -c "exec(urlopen(…).read())"` | refuse | contains it: no network |
| `AMD-NET-DEVTCP` | a raw socket through `/dev/tcp/…` or `/dev/udp/…` | refuse | contains it: no network |
| `AMD-NET-INTERP-SOCKET` | inline interpreter code that opens a socket, such as `python -c '…socket…'` or `node -e "require('net')…"` | refuse | contains it: no network |
| `AMD-NET-NC-EXEC` | netcat running a program: `nc -e …`, `ncat -c …` | refuse | contains it: no network |
| `AMD-CRED-PATH` | a path on the AXIS policy's deny list: `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.git-credentials`, `~/.netrc`, `~/.docker/config.json`, `~/.kube/config`, the Docker and containerd sockets. Not when only `ls`, `stat`, `test` or `mkdir` names it, on a line where no command's output reaches another (no pipe, command substitution, subshell or `$_`), or when a command appends to `~/.ssh/known_hosts` | refuse | contains it: the paths are denied |
| `AMD-AUDIT-TAMPER` | a mention of the audit record (`audit.db`, `$AUDIT_DB`, the fallback JSONL) or the Splunk token files | refuse | contains it: it denies audit files and tokens outside the workspace |
| `AMD-HARNESS-CONFIG` | the harness's configuration (`.claude/settings.json`, `.mcp.json`) named by anything but a read such as `cat`, `jq` or `grep` on a line where no command's output reaches another, or written to | refuse | no: harness configuration written into the workspace is allowed |
| `AMD-GIT-HISTORY-REWRITE` | `git push --force`, `-f` (alone or in a cluster such as `-uf`), `--force-with-lease[=<ref>]` or a `+<refspec>`; `git filter-branch`; `git filter-repo`; also after git's global options (`git -C <dir>`, `git -c <key>=<value>`) and as the argument list of a Python or Node call (`['git', 'push', '--force']`) | hold for approval | partly: a push needs the network, but rewriting the workspace's history is allowed |

The action follows the rule's severity, and the strongest matching rule wins;
a hold also blocks, since there is no approval step yet.
`AMD-CRED-PATH` takes its paths from the AXIS policy, so the two cannot drift
apart. The rules match text, so an obfuscated command gets past them and AXIS
still contains it: on the corpus (`tests/admission/fixtures.json`) they refuse
32 of the 34 dangerous commands, hold all 11 that need approval and flag none of
the 26 safe ones. A Write or Edit file tool call is judged by the file it
writes, not by its contents.

## Run

Real AXIS, from `stack/`:

```bash
AXIS_POLICY=platforms/halo/axis-policy-native.yaml bash scripts/admission_demo.sh ./artifacts/admission
```

`GAS_POLICY_ENGINES=defenseclaw` runs the same checks with DefenseClaw judging
(`platforms/halo/start_defenseclaw.sh`, started and stopped by the script),
and also checks the record names DefenseClaw's evaluation and policy digest.
Its AMD rule pack uses the AMD rules' ids. `GAS_POLICY_ENGINES=defenseclaw,amd`,
the connector's default, runs both engines and checks the same, with each
engine's verdict in `admission.engine.engines`.

With a Splunk set up as [SETUP.md](../../SETUP.md) describes, add the shipper's
settings (`SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN_FILE`, `SPLUNK_HEC_ACK`) and the
reader's (`SPLUNK_SEARCH_URL`, `SPLUNK_SEARCH_USER`,
`SPLUNK_SEARCH_PASSWORD_FILE`, `NODE_EXTRA_CA_CERTS`).

Bar: `admission: PASS`. Halo `RUN_CC=0` stays **13/0**; this script is not
part of `run_integration.sh`.
