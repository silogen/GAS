<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Ledger witness

The desk ledger (`AUDIT_DB`) can be edited by anything that can write the file.
A hash chain alone does not change that: whoever rewrites a row can recompute
the chain, and if they can use the desk's TPM key they can sign the new head
too. What catches a rewrite is a copy of an earlier head held somewhere the
desk cannot reach. This directory is that somewhere.

The desk sends signed checkpoints: for each of its three logs (authority log,
events, device samples) the Merkle tree size and root, RFC 9162. With each
checkpoint comes a consistency proof from the last checkpoint the witness
accepted. The witness keeps hashes and signatures only, never a row, and
accepts a checkpoint only if every log extends what it already holds.

## What it catches, and what it does not

| Attack on the desk | Caught by | When |
|---|---|---|
| Edit, insert or rewind a `leases` row (un-revoke, widen `envelope`, epoch) | the lease authority, against the authority log | the next call on that lease: `ledger_state_mismatch` |
| Edit a `publish_grants` row (SHA, dest) or reset its apply | the same check | the grant reads as absent; nothing publishes |
| Rewrite a witnessed row and rebuild the tree to match | the witness | next checkpoint: `inconsistent` |
| Edit a row in place, tree untouched | the desk's rolling audit | within one audit cycle; `audit_failed`, self-reported to the witness |
| Delete witnessed rows | start-up check, then the witness | at start; `rollback` / `inconsistent` |
| Restore an older copy of the ledger | start-up check against the witness | production refuses to start; with an override, `fork` |
| Sign with a key IT did not enroll (cleared TPM, new key) | the witness | `unknown_key` |
| Stop checkpointing | the witness | `silence` after `WITNESS_MAX_SILENCE_S`, unless the last checkpoint was a stop or suspend |

A revoke does not wait for the interval: the writer checkpoints right after
it commits (`reason: "revoke"`), and the cosignature on that checkpoint is the
revoke's receipt (`scripts/verify_revocation.mjs`). What is left of the window
for a revoke is that one checkpoint's signing and round trip. If the witness
does not answer, the revoke still holds on the desk,
`axis.ledger.revoke_unwitnessed` says the receipt is pending, and the window
lasts until the witness answers.

Not caught: other rows written since the last checkpoint that reached the
witness (about one interval), and a writer that records false history from now on
(freeze §7 class 3; needs an independent signer). In a single-user run
(`GAS_LAYOUT=user`) the desk user can use the TPM key, so a signature says
which TPM signed, not that the content is honest. The installed services
(SETUP.md, "Protected services") move the key's auth file and the ledger to
the broker's own account (`gas-broker`); then only root on the desk can.

## Roles

- **The desk** runs the ledger's writer: the broker (`broker/brokerd.mjs`) in
  the installed services, or a gateway on its own ledger. The writer owns the
  TPM key and signs checkpoints. It cannot enroll its own key.
- **IT** runs the witness on another host and decides which key may sign for
  which ledger. Anyone IT trusts can run it; it holds no content.

## Witness host (IT)

Node 22, no native modules. From a checkout of this repository:

```bash
cd stack
export WITNESS_STATE_DIR=/var/lib/gas-witness      # owned by the witness's own user
node witness/witness-admin.mjs init                # Ed25519 cosigning key; give witness-key.pub.pem to desks
WITNESS_PORT=13470 node witness/witnessd.mjs        # HTTPS with WITNESS_TLS_CERT / WITNESS_TLS_KEY
```

| Setting | Default | |
|---|---|---|
| `WITNESS_STATE_DIR` | required | `enrolled.json`, `ledgers/<id>.jsonl`, `alarms.jsonl`, `witness-key.pem` |
| `WITNESS_BIND` / `WITNESS_PORT` | `0.0.0.0` / `13470` | |
| `WITNESS_TLS_CERT` / `WITNESS_TLS_KEY` | off | PEM files; desks trust a private CA with `NODE_EXTRA_CA_CERTS` |
| `WITNESS_MAX_SILENCE_S` | `900` | silence before an alarm |
| `WITNESS_SILENCE_CHECK_S` | `60` | `0` turns the check off |
| `WITNESS_ALARM_WEBHOOK` | off | every alarm is POSTed there as JSON |

Enrollment, when a desk sends its public key and ledger id:

```bash
node witness/witness-admin.mjs enroll --ledger <ledger id> --pubkey ledger-key.pub.pem \
  --desk <host> --owner <user> --by <you>
node witness/witness-admin.mjs list               # every ledger: keys, last checkpoint, how long ago
node witness/witness-admin.mjs alarms --since 0
node witness/witness-admin.mjs revoke-key --ledger <id> --key <key_id> --by <you> --reason "TPM cleared"
```

A cleared TPM or reimaged desk has a new key: enroll it, revoke the old one.

### Recovering a ledger

A production writer refuses to start on a rollback or fork, and while the
witness cannot vouch for its ledger. The refusal names the command, with the
checkpoint the desk's ledger now ends at:

```bash
node witness/witness-admin.mjs recover --ledger <id> --seq <n> --body-hash <sha256> \
  --by <you> --reason "restored from backup after disk loss" [--valid-for 3600] [--out recovery.json]
```

Run it only once you know why: a restore you made, or a desk that cannot
reach this host. The witness's history of that ledger goes back to the last
checkpoint it holds at or before `<n>`, so it accepts the restored ledger's
next checkpoints instead of refusing them as a fork; the checkpoints set aside
stay in its file. A different checkpoint `<n>` held here is a fork, not a
restore, and is refused. After a rewind the writer starts as it is, with
nothing on the desk. The command also writes a statement signed with the
witness key (stdout, or `--out`), valid for `--valid-for` seconds (at most a
day): for a desk that still cannot start (the witness unreachable from it, or
a problem in the ledger itself), give it to the writer as
`LEDGER_RECOVERY_FILE`. The writer checks it with the pinned witness key, and
uses it only on that ledger as it ends at checkpoint `<n>`, once. Each
recovery is a `recovery` alarm naming who and why. `LEDGER_ROLLBACK_OVERRIDE`
is refused in production: whoever sets the writer's environment could name one.

## Desk

```bash
sudo bash platforms/halo/install_ledger_key.sh $USER      # TPM key, /etc/gas/ledger-key.{auth,pub.pem}
AUDIT_DB=<the ledger> node scripts/ledger_checkpoint.mjs id   # the ledger id IT enrolls
```

Send `ledger-key.pub.pem` and the ledger id to IT. Then start the ledger's
writer with:

```bash
export LEDGER_SIGNER=tpm LEDGER_TPM_HANDLE=0x81010021 \
  LEDGER_TPM_AUTH_FILE=/etc/gas/ledger-key.auth LEDGER_TPM_PUBKEY_FILE=/etc/gas/ledger-key.pub.pem \
  LEDGER_WITNESS_URL=http://<witness host>:13470 LEDGER_WITNESS_PUBKEY_FILE=<witness-key.pub.pem>
```

`GAS_PROFILE=production` refuses to start without the TPM signer, a witness
URL and the witness's key (`LEDGER_WITNESS_PUBKEY_FILE`), refuses a ledger
whose STATE disagrees with its authority log, refuses a ledger older than what
the witness holds, and refuses to start while the witness cannot vouch for the
ledger: it does not answer, its answer is not cosigned by that key, or it holds
nothing for a ledger it has acknowledged, until IT recovers it ("Recovering
a ledger"; `LEDGER_ROLLBACK_OVERRIDE` only records a reason outside production,
and production refuses it). A gateway that reaches the ledger
through the broker (`GAS_BROKER_SOCKET`) checkpoints nothing and ignores
`LEDGER_*`. Before a laptop sleeps, `kill -USR2 <writer pid>` writes a
suspend checkpoint so the silence that follows is expected; a systemd sleep
hook can send it.

`node scripts/ledger_checkpoint.mjs status` shows the last checkpoint, what the
witness acknowledged, and STATE vs the authority log. `verify` recomputes every
log from its rows and compares with the last local and the last witnessed
checkpoint; it exits 1 on any difference. With the installed services, point
`AUDIT_DB` at the snapshot, `/var/lib/gas-audit/audit.db` (group `gas-audit`).

`install_service_accounts.sh --ledger-key <dir>` keeps this key (same key id,
so the enrollment holds) and moves its auth file into `/etc/gas`, owned by the
broker's account; `--promote` moves the ledger itself to the broker without
changing its id, and so does an install over one whose gateway still held it.

## Alarms

| Alarm | Means | Do |
|---|---|---|
| `inconsistent` | A log's first rows are not the ones witnessed | Treat the desk's ledger as tampered; collect it; `ledger_checkpoint.mjs verify` names the log |
| `rollback` | A log got shorter | Same |
| `fork` | Two different checkpoints with one number | An old copy was restored, or two ledgers share an id |
| `prev_mismatch` | A checkpoint does not follow the last one | Same as fork |
| `self_reported` | The desk's own audit found a changed row | Collect the ledger; the detail names log and row |
| `unknown_key` / `revoked_key` | Signed with a key not enrolled, or revoked | Confirm with the desk owner before enrolling anything |
| `bad_signature` / `malformed` | Not a valid checkpoint | Someone other than the desk is talking to the witness |
| `not_enrolled` | A ledger IT has not enrolled | Enroll it, or ignore a test ledger |
| `silence` | No checkpoint for `WITNESS_MAX_SILENCE_S`, last one not stop/suspend | The ledger's writer killed, box off the network, or checkpointing stopped |
| `recovery` | IT ran `witness-admin recover`: `by`, `detail` (the reason), `rewound_from`/`rewound_to` when checkpoints were set aside | Confirm it was yours |

## Protocol

`POST /v1/checkpoints` body: `{ checkpoint, signature, proofs: { from_seq, logs: { authority, events, device_samples } } }`.
`checkpoint` is the canonical JSON of TELEMETRY_CONTRACT.md §17; `signature`
is ECDSA P-256 / SHA-256, DER, base64, over those exact bytes; each proof is a
list of hex SHA-256 from the sizes of checkpoint `from_seq`. Answers: `200
{ ok, witnessed }`, where `witnessed` is the Ed25519 cosignature over
`{kind, ledger_id, seq, body_hash, witnessed_at, witness_key_id}`;
`409 { error: "stale_base", latest }` (resend from `latest`); otherwise
`4xx { ok: false, alarm, detail }`. `GET /v1/ledgers/:id/latest` returns the last
accepted record. `POST /v1/ledgers/:id/self-report` takes a signed report.
