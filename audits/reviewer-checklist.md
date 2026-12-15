# Independent reviewer checklist

For reviewers with Bitcoin Core / cryptography / wallet expertise. Please
report findings as GitHub issues (template: *Prior art / security*).

## Novelty
- [ ] Does any component duplicate BIP-360/361, SHRINCS, Hourglass, BitMEX rescue, PACTs, or the Jan-2027 drafts? (Most valuable possible finding.)
- [ ] Is MSE-1 anything beyond "verify sighash + check destination" done by a correct wallet? Where exactly is the added safety?

## Specification
- [ ] Policy lattice: is PQ_ONLY ⊃ HYBRID_AND the right monotonicity call? Counterexamples?
- [ ] Stateful interlock: sufficient for SHRINCS-style counters? Backup/restore edge cases?
- [ ] QMR: does genesis binding + single-use intent fully prevent replay? Privacy of linkage acceptable?
- [ ] Lifecycle: missing states/events (RBF-in-place, reorg past confirmation, partial multi-input migration)?

## Prototype (simulation only — check that we never claim otherwise)
- [ ] `python3 -m unittest` passes; vectors regenerate deterministically.
- [ ] Any place toy MACs could be mistaken for real signatures?
- [ ] Error-code coverage vs threat model A1–A6.

## Process
- [ ] BIP draft (`bip-draft/`) follows BIP-2/3 format & licence; author email placeholder replaced before submission.
- [ ] Outreach drafts ask for critique, not adoption; no spam to bitcoin/bitcoin.

Verdict scale: ACK / Concept ACK / NACK-with-reasons (Bitcoin Core convention).
