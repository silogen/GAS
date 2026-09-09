<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Policy digest / TPM PCR 16 (H0.1)

D0 is the Bash-closed door. H0 is a different question: did this box load the
**agreed** policy/gateway digest? If the hash differs, **do not start**.

The TPM quote (Halo fTPM, PCR **16**, not PCR 0–7) is hardware-signed proof of
that same digest. Extend is `HASH(old || digest)` — the PCR value is **not**
equal to the file hash. The quoting key is an owner-hierarchy restricted
signer (not `tpm2_createak` under a generic primary — that hits EK policy
`0x99D`). Software still aborts. The chip does not mint `lease_id` and does
not set `ATTESTATION_CHOKEPOINT=verified`.

## Controls

- **Pass:** loaded file matches `EXPECTED_POLICY_DIGEST` → start (D0 still
  required).
- **Fail:** Finance Policy v11 when v12 was agreed → abort.

M5 merkle, SEV-SNP, L4, and sealed skills are not this increment.

## Run

```bash
export ATTESTATION_CHOKEPOINT=verified
node scripts/policy_digest_demo.mjs ./artifacts/policy-digest

# Halo live quote (after tpm2-tools + tss):
export REQUIRE_TPM_QUOTE=1
export POLICY_FILE=platforms/halo/axis-policy-native.yaml
export EXPECTED_POLICY_DIGEST="$(node scripts/hash_policy.mjs "$POLICY_FILE")"
bash scripts/require_policy_digest.sh
```

Bar: `policy digest: PASS`. Halo `RUN_CC=0` stays **13/0**.
