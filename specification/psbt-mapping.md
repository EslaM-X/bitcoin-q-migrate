# PSBT integration for MSE-1 (BIP-174 / BIP-370)

**Status:** implementation guidance (Applications layer). Requires **no consensus
change and no BIP-174 extension** for Layer 0.

## Why this document has two layers

BIP-174 is explicit about key type `0xFC` (Proprietary Use Type):

> *"The proprietary use type is for private use by individuals and
> organizations who wish to use PSBT in their processes. ... This type must be
> used for internal processes only."*

A public specification MUST NOT allocate a public meaning to `0xFC`. Doing so
would violate BIP-174 and invite an immediate NACK from PSBT maintainers.
Therefore:

- **Layer 0 (recommended, normative for MSE-1 adopters):** MSE-1 is evaluated
  using only **standard** PSBT fields plus the owner's out-of-band intent and
  the chain context. Zero new key types, zero BIP-174 changes.
- **Layer 1 (experimental, explicitly NON-standard):** an `0xFC` namespace
  identified by `QMIGRATE-EXP` for local prototyping and conformance fixtures
  only. It is not a public registry and MUST NOT be cited as an allocated
  standard. If real wallets need embedded intent metadata, a dedicated key type
  must be registered by amending BIP-174 after implementation experience.

## Layer 0 — MSE-1 inputs from standard PSBT fields

| MSE-1 input | Source | Rule |
|---|---|---|
| `source.txid`, `source.vout` | `PSBT_GLOBAL_UNSIGNED_TX` input `prevout` | internal byte order; must match the UTXO provided in the input map |
| `source.amount_sats` | `PSBT_IN_WITNESS_UTXO` (or `PSBT_IN_NON_WITNESS_UTXO`) | must equal the spent output's value; signer verifies UTXO hash against prevout (BIP-174 Signer rules) |
| `source.policy`, `destination.policy` | owner's out-of-band intent + exposure classification (BIP-362) | never inferred from an unauthenticated PSBT field |
| `destination.script_pubkey`, `destination.amount_sats` | `PSBT_GLOBAL_UNSIGNED_TX` output(s) | recompute `destination_commitment` from the actual outputs and compare with the owner-confirmed intent |
| `fee_sats` | `sum(source amounts) − sum(output amounts)` | must satisfy MSE check 8 (`0 < amount(U_d) + fee ≤ amount(U_s)`); reject implausible fee / fee-drain |
| `algo_id`, `algo_version` | owner's intent, pinned by fail-closed registry (MSE-1 §5) | never chosen by the PSBT updater |
| `context.genesis_hash`, `current_height` | Bitcoin node / chain context of the auditing wallet | rejects regtest→mainnet and fork replay |
| `intent_id`, `expires_at_height` | owner's signed intent envelope (out-of-band) | single-use, unexpired (MSE-1 §7) |
| `classical_valid`, `pq_valid` | signer's actual authorization verdicts | MSE check 1 and check 4 consume these; PSBT `PARTIAL_SIG` alone is NOT an MSE-1 proof |
| `stateful_signer` | signer attestation QMATT1 (out-of-band or Layer 1) | mandatory for stateful algorithms |
| `evidence_extra` | QMR fields only (allow-list) | `MSE-ERR-LEAK-01` forbids any secret-bearing field |

### Signer gate (before releasing any signature)

1. Parse the PSBT strictly per BIP-174: magic `psbt\xff`, minimal compact-size
   encoding, unique keys per map, exact map counts, no trailing bytes.
2. Recompute `destination_commitment` from `PSBT_GLOBAL_UNSIGNED_TX` outputs;
   compare with the owner-confirmed intent. Mismatch ⇒ `MSE-ERR-BIND-01`:
   **do not sign**. This is the direct defence against coordinator destination
   substitution.
3. Verify the spent UTXO's script/amount against the input map (BIP-174 Signer
   "Data Signers Check For"), then run MSE-1 checks 1–9 in spec order.
4. On pass, sign; on failure, emit the named `MSE-ERR-*` code to the UI and do
   not add a partial signature.

### Post-confirmation gate

After broadcast, the wallet MUST NOT treat `BROADCAST` as success
(`state-machine.md`). Derive `txid` from the final transaction, read
`block_height` and `confirming_block_hash` (`getblockhash`, **reversed to
internal byte order**), build the QMR v2 receipt, and check on reorg that
field `0x0B` is still on the active chain at `0x0A` and contains `0x09`.

## Layer 1 — experimental `QMIGRATE-EXP` proprietary keys (NON-STANDARD)

Key layout per BIP-174:

```
<keylen> 0xFC <idlen=12> "QMIGRATE-EXP" <subtype: CompactSize> <value>
```

| Subtype | Value encoding | Meaning |
|---|---|---|
| 1 | 32 B internal order | `intent_id` |
| 2 | 32 B internal order | `genesis_hash` |
| 3 | ASCII | `policy_id` |
| 4 | ASCII | `algo_id` |
| 5 | 2 B big-endian | `algo_version` |
| 6 | 4 B big-endian | `expires_at_height` |
| 7 | 1 B (`0x00`/`0x01`) | `explicit_policy_change` |
| 8 | ASCII | `policy_change_threat_model` |
| 9 | 32 B | `QMRHash` (post-confirmation only) |

An MSE-1 implementation MUST ignore `0xFC` keys belonging to other
identifiers and MUST pass unknown keys through unchanged when re-serializing
(BIP-174). Layer 1 keys are never a substitute for Layer 0 derivation: a
proprietary `destination_policy` or `QMRHash` is unauthenticated metadata and
is **not** trusted input to MSE-1.

## Conformance fixture

`test-vectors/psbt-example.json` is generated deterministically by
`prototype/generate_psbt_example.py` and checked by
`prototype/test_psbt.py`. It contains:

- a BIP-174 v2 PSBT with `PSBT_GLOBAL_UNSIGNED_TX`, `PSBT_GLOBAL_VERSION`,
  `PSBT_IN_WITNESS_UTXO`, `PSBT_IN_SIGHASH_TYPE` and Layer 1 experimental keys;
- the derived Layer-0 predicate inputs (`fee_sats=1000`,
  `destination_amount_sats=99000`, `signed_destination_matches=true`);
- the expected `destination_commitment` and `QMRHash`, plus internal/RPC
  display txid forms.

`prototype/qmigrate/psbt.py` implements strict parsing/serialization, Layer-0
reconstruction, and Layer-1 embed/extract with stdlib only.

## Future standardization path

1. Ship Layer 0 in wallets; gather implementation reports.
2. If embedded intent/attestation metadata proves necessary, draft a concrete
   BIP-174 amendment registering dedicated global/input key types (never
   squatting `0xFC`) and coordinate with BIP-174 maintainers.
3. Keep QMR off-chain and optional; no block space or standardness change is
   requested by this document.
