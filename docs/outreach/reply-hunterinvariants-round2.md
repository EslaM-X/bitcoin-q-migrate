# Draft reply — hunterinvariants round 2 (Reply All on the bitcoindev thread)

Hi hunterinvariants,

Thank you for checking the vectors and for the four answers — addressing
each remaining gap:

1. **Byte order:** picked one order for all QMR hash fields (0x02, 0x03,
   0x09, 0x0B): **internal byte order**. The vector previously stored the
   genesis hash in RPC display order; it now stores internal order and
   lists the RPC display form alongside. The spec notes that
   `getblockhash` / `getrawtransaction` display hex must be reversed
   byte-wise before encoding or verification. (The published QMRHash
   therefore changes from 3c030793... — expected, and covered by tests.)

2. **Binding:** the spec now states explicitly that 0x0B must be the block
   at height 0x0A on the observed chain and must contain transaction 0x09;
   an auditor checks both active-chain membership and inclusion. Height
   alone is called out as insufficient.

3. **Reorg into a replacement block containing the migration:** added the
   `reorg_replaced_with_tx` event from CONFIRMED, VERIFIED and RECONCILED
   to UNKNOWN. The receipt for block A is stale once 0x0B changes, so the
   wallet re-verifies and re-reconciles with a fresh receipt bound to B.
   Covered in lifecycle tests and the model-checker invariants.

4. **Paper Section 8:** corrected — old-key retirement is now described as
   a separate explicit recovery-policy decision (with local
   confirmation-depth policy), never implied by RECONCILED alone.

Plus your Q2/Q3 recommendations, also implemented:

- HYBRID_AND -> PQ_ONLY is removed from the monotonic table: it is now an
  explicit policy change requiring an explicit owner action and a stated
  threat model (MSE-ERR-POL-03), with tests both ways.
- Stateful interlock: reserve-before-release is required (MSE-ERR-STF-04;
  power loss after reservation is safe, releasing unreserved is not), and
  a possible sibling restored from the same backup forces the stateless
  fallback (MSE-ERR-STF-05), with tests. The spec now states what a
  coordinator can verify per signature, and that device attestation alone
  does not establish cross-device state uniqueness.

On Q1: grateful for the BIP 174/370/361/362 check — recorded in the
prior-art matrix with the novelty verdict unchanged.

On Q4: following your suggestion, keeping the independent draft and
vectors for now, aiming for a second implementation before proposing an
Applications-layer Specification BIP.

Suite is now 33 adversarial tests, all passing; lifecycle model-check
covers the reorg variants (26,322 paths, invariants hold):
https://github.com/EslaM-X/bitcoin-q-migrate

Please let me know if the byte-order choice or anything else needs
adjusting.

Best regards,
EslaM-X
