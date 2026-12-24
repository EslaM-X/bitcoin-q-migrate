# Specification at a glance (v0.2.3)

One-page orientation for reviewers. Full details in `specification/`.

## MSE-1 — nine ordered checks (`specification/mse-1.md`)

Evaluated in order 1..9; **all** failures are reported (fail closed), except
chain-binding `RPL-03` which short-circuits on `evaluate_on_chain`.

| # | Check | Named errors |
|---|---|---|
| 1 | Classical ownership authorization | `MSE-ERR-OWN-01` |
| 2 | Destination commitment binding | `MSE-ERR-BIND-01` |
| 3 | Policy monotonicity lattice | `MSE-ERR-POL-01`, `MSE-ERR-POL-03` |
| 4 | Hybrid/PQ authorization completeness | `MSE-ERR-POL-02` |
| 5 | Fail-closed algorithm registry + min version | `MSE-ERR-ALG-01`, `MSE-ERR-ALG-02` |
| 6 | Stateful-signer interlock (QMATT1) | `MSE-ERR-STF-01..05` |
| 7 | Intent replay, expiry, genesis binding | `MSE-ERR-RPL-01/02/03` |
| 8 | Amount conservation (`0 < amount + fee ≤ source`) | `MSE-ERR-AMT-01` |
| 9 | No secret-bearing evidence | `MSE-ERR-LEAK-01` |

Policy lattice:

```
CLASSICAL_ONLY -> CLASSICAL_ONLY | HYBRID_AND | PQ_ONLY   (upgrade allowed)
HYBRID_AND     -> HYBRID_AND                              (PQ_ONLY needs explicit
                                                           threat model: POL-03)
PQ_ONLY        -> PQ_ONLY                                 (no downgrade: POL-01)
```

## QMR v2 — canonical receipt (`specification/qmr-format.md`)

`QMRHash = SHA256("QMR2" ‖ CanonicalEncode(E))`

TLV: `1-byte field id ‖ u16be length ‖ value`, ids `0x01..0x0B` strictly
increasing, exact lengths, no trailing bytes, unknown id / version ≠ 2 ⇒
reject. All 32-byte hash fields use **internal byte order** (serialized header
order); RPC display hex (`getblockhash`) must be reversed byte-wise.

| id | field | size |
|---|---|---|
| 0x01 | version (MUST be 2) | 1 B |
| 0x02 | genesis_hash | 32 B |
| 0x03 | source_txid | 32 B |
| 0x04 | source_vout | 4 B |
| 0x05 | destination_commitment | 32 B |
| 0x06 | policy_id | ASCII |
| 0x07 | algo_id | ASCII |
| 0x08 | algo_version | 2 B |
| 0x09 | migration txid | 32 B |
| 0x0A | block_height | 4 B |
| 0x0B | confirming_block_hash | 32 B |

Published vector:
`e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70`.
QMR is a **receipt**, not a signature; it proves no ownership by itself.

## Lifecycle (`specification/state-machine.md`)

```
DISCOVERED -> PREPARED -> AUTHORIZED -> BROADCAST -> CONFIRMED -> VERIFIED -> RECONCILED
   |             |            |            |            |            |           |
 REJECTED     REJECTED     REJECTED    UNKNOWN      UNKNOWN      UNKNOWN     UNKNOWN
                                      (timeout)                              CONFLICTED
```

Reorg events (`reorg_orphaned`, `reorg_competing_confirmed`,
`reorg_replaced_with_tx`) exist **only** at `CONFIRMED`, `VERIFIED` and
`RECONCILED`. `RECONCILED` is not terminal. `REJECTED` and `CONFLICTED` are.
All I1–I9 invariants are exhaustively asserted over 26,322 bounded paths in
`formal-model/model_check.py`.

## PSBT (BIP-174/370) — `specification/psbt-mapping.md`

- **Layer 0 (recommended):** zero new PSBT keys; derive MSE inputs from
  `PSBT_GLOBAL_UNSIGNED_TX`, UTXO maps, and owner intent/chain context.
- **Layer 1 (experimental, NON-standard):** `0xFC` identifier
  `QMIGRATE-EXP` for local prototyping only; never a public registry.

## Boundaries

No consensus change, no central authority, no production PQ crypto in this
repo, no key retirement on `BROADCAST`. See `SECURITY.md` and
`docs/limitations.md`.
