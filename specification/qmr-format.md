# QMR — Quantum Migration Receipt format (v2)

A QMR is deterministic evidence *about* a migration, reconstructible from
the migration transaction plus the owner's intent. **A QMR hash is not a
signature and proves no ownership by itself** — ownership proof is Bitcoin's
spend authorisation (MSE check 1). The QMR makes the migration auditable
without trusting the wallet/coordinator that performed it.

```
QMRHash = SHA256( "QMR2" ‖ CanonicalEncode(E) )
```

## Fields (fixed order, TLV: 1-byte field id ‖ u16be length ‖ value)

| id | field | type | notes |
|---|---|---|---|
| 0x01 | version | u8 (`2`) | format version (v2 adds field 0x0B; v1 receipts superseded) |
| 0x02 | genesis_hash | 32 B | chain binding; rejects cross-network replay |
| 0x03 | source_txid | 32 B | internal byte order |
| 0x04 | source_vout | u32be | |
| 0x05 | destination_commitment | 32 B | `SHA256("QMDEST1"‖…)` per mse-1 §2 |
| 0x06 | policy_id | ascii | `CLASSICAL_ONLY`/`HYBRID_AND`/`PQ_ONLY` |
| 0x07 | algo_id | ascii | registry identifier |
| 0x08 | algo_version | u16be | pinned parameter version |
| 0x09 | txid | 32 B | migration transaction |
| 0x0A | block_height | u32be | confirmation height |
| 0x0B | confirm_block_hash | 32 B, internal byte order | block the wallet observed at confirmation; covered by QMRHash so an auditor can check that block is still on the active chain and contains the transaction (reorg handling; confirmation depth remains local policy) |

`verification_result` is deliberately **not** inside the hash: it is a
separate, optional attestation by an auditor over `(QMRHash, result,
auditor-id)`. Self-asserted results inside a hash of public facts would
add no security and invite confusion.

## Byte order and binding

- **Byte order (all hash fields):** fields 0x02 (genesis), 0x03 (source
  txid), 0x09 (txid) and 0x0B (confirming block) are **internal byte
  order** — the serialized header order. RPC display hex returned by
  `getblockhash` / `getrawtransaction` is the reverse and MUST be reversed
  byte-wise before encoding or verification. Test vectors store internal
  order and list the RPC display form alongside for cross-checking.
- **Binding:** field 0x0B MUST be the hash of the block at height 0x0A on
  the chain the wallet observed, and that block MUST contain transaction
  0x09. Height alone is insufficient (a reorg can keep the height and
  change the block). An auditor MUST check both active-chain membership
  of 0x0B and inclusion of 0x09 in it.
- **Version:** a verifier MUST reject any receipt whose version field is
  not `2` (a hash computed under the v1 `QMR1` domain never verifies a
  v2 receipt).

## Encoding rules
- Canonical: fields in id order, no optional fields in v2, no trailing bytes.
- Reorg rule: a receipt whose confirming block is orphaned is retained for
  audit but its completion status is withdrawn (lifecycle → `UNKNOWN`, or
  `CONFLICTED` if a competing spend confirms); re-confirmation requires
  verification against the new block and a **fresh** receipt.
- Integers fixed-width big-endian as tabled. Hashes in internal byte order.
- Unknown field id ⇒ reject (fail closed), do not skip.

## Placement (v0.2 decision)
**Off-chain, optional.** Wallets/auditors may store or transmit QMRs (e.g.
exchange migration proofs, custody audits, inheritance records). No block
space, standardness change, or consensus change is requested. An on-chain
variant (e.g. committing `QMRHash` as an `OP_RETURN` in a *separate*
transaction the owner deliberately makes) is future work requiring its own
privacy analysis — linkage of source and destination is exactly what
default receipts must not force.

## Privacy
The destination commitment hides the scriptPubKey preimage from parties
who only see the receipt, but source outpoint + txid still link the two
sides for anyone holding the receipt. Treat QMRs as private records;
share hashes/commitments externally, full receipts only with auditors.

## Reference implementation & vectors
`prototype/qmigrate/mse.py: QMRReceipt`, deterministic vectors in
`test-vectors/vectors.json` (regenerate: `cd prototype && python3 generate_vectors.py`).
