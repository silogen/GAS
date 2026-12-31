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
| Start the ledger's writer on code, AXIS policy or lease limits IT did not pin, or a catalog no authority manifest signed, or change one of them while it runs (with an AK pinned; [Attested checkpoints](#attested-checkpoints)) | the witness, from the TPM quote | the first checkpoint after the start or change: `measurement_unpinned` / `catalog_unsigned` |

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
nothing for a ledger it has acknowledged (`LEDGER_ROLLBACK_OVERRIDE=<reason>`
starts it anyway and records the reason). A gateway that reaches the ledger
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

## Attested checkpoints

A cosignature says the witness saw this checkpoint and that it extends what
came before. With an attestation key (AK) pinned for the ledger it says more:
that the software which sent the checkpoint had, at its start, the code,
policies and catalog IT pinned, as the desk's TPM reports them.

**What is measured.** At every start, before its first checkpoint, the broker
(`broker/attestation.js`) extends PCR 15 with four measurements, in order,
and records them in the ledger (`broker.attestation.measured`):

| Component | Digest |
|---|---|
| `code` | SHA-256 of the `sha256sum` listing, paths byte-sorted, of every file the broker and gateway load under `stack/` (`approver broker gateway isolation_sandbox/client mcp_launcher scripts shared package.json package-lock.json`), as the release lists its files in `SHA256SUMS`. `scripts/attestation_pins.mjs` prints it for a tree. |
| `catalog` | the catalog file in force, sent with the authority manifest that signs it |
| `axis_policy` | the three envelope policies, `axis-capabilities.yaml` and the admission rules (`ADMISSION_RULES`, else `platforms/halo/admission-rules.yaml`), as one digest over their digests |
| `lease_limits` | `lease-limits.yaml` |

Each extension is `SHA-256(canonical {v, gen, component, digest})`, and the
broker keeps them, in order, in `attest-events.jsonl` next to the ledger so a
verifier can replay PCR 15. `gen` counts the broker's starts since the TPM
last reset the PCR (a reboot). All four are taken again before every quote. A
change, such as a catalog or policy edited while the broker runs (which takes
effect without a restart) or changed code, is extended into the PCR and
recorded before that quote is made.

**Why PCR 15.** PCRs 0-7 belong to the firmware and boot chain. 16 and 23 can
be reset by software, and 17-22 belong to late-launch (DRTM). Among 8-15,
which reset only at boot, Linux uses 8-14 for the boot loader, kernel
command line, unified kernel images and shim. systemd uses 15 only in
unified-kernel-image setups that measure a machine identity, which Halo does
not use. If something else has extended PCR 15, the broker's log does not
replay to it, and the broker refuses to start in production rather than share
the register. `GAS_ATTEST_PCR` and `enroll-ak --pcr` take 8 to 15 only.

An extend the TPM refused leaves no line in `attest-events.jsonl`: after a
failed one the broker reads the PCR to see whether the TPM took it. A last
line cut short is dropped, and after a reboot the log starts over.

**Each checkpoint.** A checkpoint names what the broker ran under when it was
made: `measured: { gen, pcr_value, components }`. To send it, the broker asks
the witness for a nonce (`POST /v1/ledgers/:id/challenge`), in a request
signed with the ledger key, so no one else can use the desk's nonces up; the
desk's clock must be within 5 minutes of the witness's. It then has the TPM
quote PCR 15 with the AK,
over qualifying data `SHA-256("gas-attest/1\n" || nonce || body_hash)`. It
sends the quote, its signature and the event log with the checkpoint. The
witness cosigns only if the quote verifies under the pinned AK, the nonce is
one it issued in the last 120 s and never saw before, the qualifying data
names this checkpoint, the event log replays to the quoted PCR value, and
every measurement since the PCR was last reset is pinned (for a catalog:
signed by a manifest under the anchors IT pinned). Otherwise it refuses, with
the alarm named below, and records the alarm. The desk records
`axis.ledger.witness_refused` and sends nothing more until it restarts. The
cosignature carries the verdict: `attestation: { status: "attested", trust,
ak_key_id, pcr, pcr_value, reset_count, generation, measurements,
catalog_manifest }`, or `{ status: "unattested", reason }` for a ledger with
no AK pinned.

**A checkpoint sent later.** A quote shows this boot only. A checkpoint is
attested when the quoted event log passes through the `pcr_value` it names,
with the same components, and `generation` and `measurements` are those it was
made under. One made before the last reboot is cosigned, so the desk can go
on, but as `unattested` with the reason, and the witness records
`made_unattested`. That holds for every checkpoint left unsent across a
reboot, also one made under pinned files while the witness was offline: the
TPM no longer shows it. So does one made while the TPM did not answer, which
names no `measured`. `ledger_checkpoint.mjs verify --require-attested` fails
for such a ledger from then on. It passes only when every checkpoint is
attested, by cosignatures checked under `LEDGER_WITNESS_PUBKEY_FILE`; one not
witnessed yet, or no checkpoint at all, fails it.

A witness from before attested checkpoints has no `/challenge`. The desk then
says so in its log and as `axis.ledger.witness_unreachable`, and its
checkpoints wait until the witness is upgraded: upgrade the witness first.

**Enrolling** (after `enroll`), in this order, since the witness judges every
checkpoint against the pins the moment an AK is pinned and `enroll-ak`
refuses before them:

```bash
# desk: the AK, made under the TPM's endorsement key (EK)
sudo bash platforms/halo/install_attestation_key.sh $USER   # /etc/gas/attest-ak.pub, attest-ek.pub, attest-ek.crt if the TPM has one

# witness host: what the desk may run, from a trusted copy of the release
node scripts/attestation_pins.mjs --stack <release>/stack > pins.json   # --policies, --rules: when the desk's are not the release's
node witness/witness-admin.mjs pin --ledger <id> --pins pins.json --anchors authority-anchors.json --by <you>

# witness host: the AK; a credential only the TPM holding both the AK and that EK can open
node witness/witness-admin.mjs enroll-ak --ledger <id> --ak-pub attest-ak.pub --ek-pub attest-ek.pub \
  [--ek-cert attest-ek.crt --ek-ca <TPM maker's CA certificate>...] --by <you> --out attest-ak.credential
# desk
sudo bash platforms/halo/install_attestation_key.sh --activate attest-ak.credential   # prints the secret
# witness host
node witness/witness-admin.mjs confirm-ak --ledger <id> --secret <printed secret> --by <you>
```

With an EK certificate that chains to the CA certificates IT gives, the AK is
recorded as **ek-certified**: a TPM that maker made holds it. Give every
certificate of the chain, the intermediate too: a Nuvoton TPM's EK certificate
is issued by an `NPCTxxx ECC384 LeafCA`, which its `NPCTxxx ECC521 RootCA`
signs (both named in the certificates' CA Issuers URLs; check the root's
fingerprint out of band). Without one it
is **owner-pinned**, which is weaker. The credential still shows the AK sits in
the same TPM as the EK IT was given, but nothing outside IT's own handling
vouches that this EK is a real TPM's. `enroll-ak --owner-pinned` (no EK at all)
pins the AK as given. On a new release, `pin` its digests (without `--replace`
to accept both versions while desks upgrade). A new catalog needs no pin,
only a manifest signed under the pinned anchors.

`GAS_PROFILE=production` refuses to start without `GAS_ATTEST=tpm` and the
AK's public part (`GAS_ATTEST_AK_PUB_FILE`), and refuses when the AK is not in
the TPM or PCR 15 cannot be extended. A dev run may go without
(`GAS_ATTEST=off`, or a failure it records as `broker.attestation.unattested`).
Every checkpoint then goes to the witness marked unattested with the reason,
and a witness with an AK pinned refuses it (`unattested`).

**What it does not give.** This is measured at load, by the broker's own start
code:

- It says what the files were when the broker started and at each quote. It
  does not detect a compromise of the running process, the kernel or root,
  and code already loaded is not re-read from memory.
- The measurer is part of what it measures. Code changed together with the
  measuring code can report the pinned digests. What the quote adds is that
  the TPM, not the desk, vouches for what the start reported; it is not a
  measured boot of the OS.
- Installed dependencies (`node_modules`) and Node itself are not measured,
  only `package-lock.json`.
- A refused start stays in PCR 15 until the next reboot, so every later
  checkpoint since that reboot is refused too. That is deliberate: a witness
  cannot tell a reverted change from a hidden one.
- An attestation names what the broker ran under when it made a checkpoint,
  not when it wrote each row the checkpoint covers: the first one after a
  start also covers rows written since the last one before it.
  `ledger_checkpoint.mjs verify` reports which were attested and to what.
- It does not establish freeze §7 class 3 (a writer that records false
  history from now on) or assumption (iv), an independent signer; both remain
  non-goals (THREAT_MODEL.md).

**Tests.** `broker/attestation_swtpm.test.js` runs the whole flow on a
software TPM (swtpm, with an EK certificate): the install script, EK-certified
enrollment, attested cosignatures, a catalog no manifest signed, and the
verifier. CI installs swtpm and requires it. On a real TPM, on a desk that
`tests/developer_journeys/env/install-desk.sh services` installed,
`scripts/halo_attested_checkpoints_e2e.sh run --desk <desk.env>` covers
production, a real turn, attested cosigning, a changed gateway file and a
restart, the refusal and the verifier's verdicts. It leaves the desk
refusing until it reboots; `after-reboot` then checks that it recovers.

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
| `measurement_unpinned` | A start (or a code change) measured a digest IT did not pin; the detail names which | A release IT has not pinned yet (`pin` it), or changed files on the desk: collect the ledger and `attest-events.jsonl` |
| `catalog_unsigned` | The catalog measured is not one a manifest under the pinned anchors signs | An edited or unsigned catalog; the desk stays refused until it reboots |
| `measurement_incomplete` | A start measured fewer than the four components | A writer that is not this broker, or a failed start |
| `pcr_mismatch` | The event log does not replay to the quoted PCR | Something else extended PCR 15, or the log was edited |
| `quote_binding` | The quote names another nonce or another checkpoint | A quote reused from elsewhere |
| `nonce_unknown` / `nonce_expired` / `nonce_reused` | The nonce was not issued here, is older than 120 s, or was used | A replayed quote. The witness keeps nonces in memory, so a restart between challenge and submit gives `nonce_unknown` once; the desk retries with a new nonce after 60 s |
| `quote_signature` | The quote does not verify under the pinned AK | A different TPM or key |
| `ak_unpinned` | An attested checkpoint for a ledger with no AK confirmed | Finish enrollment (`confirm-ak`); the desk retries |
| `unattested` | An unattested checkpoint for a ledger with an AK pinned | The writer runs with `GAS_ATTEST=off` or could not reach its AK; the reason is in the detail |
| `made_unattested` | Not a refusal: a checkpoint was cosigned as unattested, as this quote does not cover what it was made under. One alarm per run of them with one reason | Expected after a reboot with checkpoints unsent. When the detail names a digest not pinned, the desk ran under it: treat as `measurement_unpinned` |

A nonce refused (`challenge_unsigned`, `challenge_time`, `challenge_replayed`,
`unknown_key`, `revoked_key`, `not_enrolled`) is in the answer only, not an
alarm, since anyone can ask.

## Protocol

`POST /v1/checkpoints` body: `{ checkpoint, signature, proofs: { from_seq, logs: { authority, events, device_samples } }, attestation }`.
`attestation` is `{ status: "quoted", ak_key_id, nonce, quote, signature, pcr, events }`
(quote: TPMS_ATTEST, signature: TPMT_SIGNATURE, both base64, as `tpm2_quote`
writes them; events: the PCR's event log) or `{ status: "unattested", reason }`.
The nonce comes from `POST /v1/ledgers/:id/challenge` with `{ request: { kind:
"gas.ledger.challenge", ledger_id, key_id, id, time }, signature }` (signed as a
checkpoint is; `id` new each time) → `{ ok, nonce, expires_at }`.
`checkpoint` is the canonical JSON of TELEMETRY_CONTRACT.md §17; `signature`
is ECDSA P-256 / SHA-256, DER, base64, over those exact bytes; each proof is a
list of hex SHA-256 from the sizes of checkpoint `from_seq`. Answers: `200
{ ok, witnessed }`, where `witnessed` is the Ed25519 cosignature over
`{kind, ledger_id, seq, body_hash, witnessed_at, witness_key_id, attestation}`
(the verdict above);
`409 { error: "stale_base", latest }` (resend from `latest`); otherwise
`4xx { ok: false, alarm, detail }`. `GET /v1/ledgers/:id/latest` returns the last
accepted record. `POST /v1/ledgers/:id/self-report` takes a signed report.
