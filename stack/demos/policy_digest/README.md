<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Policy digest / TPM PCR 16 (H0.1)

D0 is the Bash-closed door. H0 is a different question: did this box load the
**agreed** policy/gateway digest? If the hash differs, **do not start**.

The TPM quote (Halo fTPM, PCR **16**, not PCR 0–7) is hardware-signed proof of
that same digest. Extend is `HASH(old || digest)` — the PCR value is **not**
equal to the file hash. Software still aborts. The chip does not mint
`lease_id` and does not set `ATTESTATION_CHOKEPOINT=verified`.

## Three levels of evidence

H0 is evidence, not authority. D0 is the Bash-closed door (may this run
start?). The TPM does not mint `lease_id`, set `verified`, or grant a lease.

**Level 1 — software digest (required on production Claude jobs).** Load the
policy file → SHA-256 (canonical LF) → compare to the pin in
`axis-policy-native.digest`. Do **not** hash the live file to create the
expected value — that would accept a swapped policy. This proves “this
process hashed the file I expected,” because local software said so.
Weakest. Still the abort: mismatch does not start. `RUN_CC=0` does not
require the pin (Halo 13/0).

**Level 2 — PCR 16 + TPM-resident quote (Halo H0.1).** Extend the digest into
PCR 16, then `tpm2_quote` with a nonce, signed by a key created **inside**
the TPM (`fixedtpm|restricted|sign`, owner hierarchy). This proves “the TPM
observed PCR 16 in this state and signed it.” The quoting key is
non-exportable (`fixedtpm`). It is **not** an endorsement-rooted AK.
Cryptographically medium. The gap from Level 1 is the one H0 is trying to
close.

**Level 3 — EK → AK → quote.** Classic TPM attestation: `tpm2_createek`, then
`tpm2_createak`, then quote. The verifier can say the quote key is rooted in
the TPM’s endorsement hierarchy. Strongest TPM-native story. **Not this
increment.** We tried to create an attestation key (`tpm2_createak`) toward
that chain. It returned `0x99D` (policy check failed). That attempt did not
create an Endorsement Key first, so it never established EK → AK on this
box. We did not collect enough TPM policy evidence to name the cause, and
we do not attribute the failure to the fTPM. H0 does not require Level 3.
We shipped Level 2, which still gives TPM-resident, non-exportable,
hardware-signed evidence of PCR 16 and meets the H0 objective. After that
fix, Halo quoted as `owner/ecc` and did not reach the `createek`+`createak`
fallback. This demo stays at Level 2. The ledger's attested checkpoints
(`witness/README.md`, Attested checkpoints) use an EK-rooted AK and quote
PCR 15, not this demo's PCR 16; whether the AMD fTPM holds an EK certificate
is not yet verified on Halo.

Question for Level 2: can the verifier prove the quote key is TPM-resident
and non-exportable? Yes — `fixedtpm|restricted|sign` on a TPM-created object,
not a host software key signing a PCR value.

## Controls

- **Pass:** loaded file matches `EXPECTED_POLICY_DIGEST` → start (D0 still
  required).
- **Fail:** Finance Policy v11 when v12 was agreed → abort.

M5 merkle, SEV-SNP, L4, and sealed skills are not this increment.

## Level 1 vs Level 2 (`REQUIRE_TPM_QUOTE`)

`REQUIRE_TPM_QUOTE=0` (default, or unset) is **not** “H0 off.” It is Level 1
only. H0 is off only when the pin is missing and `POLICY_DIGEST_REQUIRED` is
not 1 (`RUN_CC=0` 13/0). Production Claude jobs pin and require Level 1.

### Level 1 — TPM quote off (default)

```
REQUIRE_TPM_QUOTE=0   # or leave unset
```

```
Load pin (.digest)
        ↓
Hash the selected policy file
        ↓
Compare to expected digest
        ↓
Match    → START
Mismatch → ABORT
```

No TPM commands run. The box may have no TPM. Digest match is H0 pass;
mismatch is H0 fail.

### Level 2 — TPM quote on

```
REQUIRE_TPM_QUOTE=1
```

```
Load pin (.digest)
        ↓
Hash the selected policy file
        ↓
Compare to expected digest
        ↓
Mismatch → ABORT (never reaches the TPM)
Match
        ↓
Extend digest into PCR 16   (tpm2_pcrextend; PCR = HASH(old || digest),
                             not equal to the file hash)
        ↓
Quote PCR 16                (tpm2_quote, TPM-resident restricted signer)
        ↓
Quote succeeds → START
Quote fails    → ABORT
```

Quote failure is not cosmetic. `require_policy_digest.sh` returns 1 and does
not start. Software still decides abort vs start. The chip does not mint
`lease_id` and does not set `ATTESTATION_CHOKEPOINT=verified`.

**Needs:** `tpm2-tools` on PATH (`tpm2_pcrextend`, `tpm2_quote`,
`tpm2_createprimary`, `tpm2_create`, `tpm2_load`, `tpm2_getrandom`) and a
readable `/dev/tpmrm0` or `/dev/tpm0` (discrete TPM or fTPM). Halo used
owner/ecc. This demo does not do EK→AK (Level 3); the attested checkpoints do.

**What the quote proves:** the digest was measured into PCR 16 and the TPM
signed that PCR state. It is hardware-backed evidence of the same
measurement Level 1 already compared.

## Run

```bash
export ATTESTATION_CHOKEPOINT=verified
node scripts/policy_digest_demo.mjs ./artifacts/policy-digest

# Halo live start (asks which policy to load; pin is axis-policy-native.digest):
bash scripts/h0_try_start.sh

# Halo live quote (after tpm2-tools + tss):
export REQUIRE_TPM_QUOTE=1
export POLICY_FILE=platforms/halo/axis-policy-native.yaml
bash scripts/require_policy_digest.sh
```

Bar: `policy digest: PASS`. Halo `RUN_CC=0` stays **13/0**.
