# Prior-Art Elimination Review (v0.2, 15 Dec 2026)

Purpose: prove or refute novelty. Q-Migrate's rule (§13 of the paper): any
component shown to be already covered is merged upstream or withdrawn.

## 1. BIP-360 — Pay-to-Merkle-Root (P2MR) · Draft, assigned 2024-12-18
Authors: Hunter Beast, Ethan Heilman, Isabel Foxen Duke.
- Removes the Taproot key-path spend; output commits only to a script-tree
  Merkle root (SegWit v2, `bc1z...`). Protects against **long-exposure**
  pubkey attacks; explicitly does **not** provide PQ signatures or protect
  against short-exposure (mempool) attacks.
- Q-Migrate relationship: complementary. P2MR is a plausible *destination*
  output type; MSE-1 validates the migration into it. No overlap claimed.

## 2. BIP-361 — Post Quantum Migration and Legacy Signature Sunset · Draft, assigned 2026-02-11
Authors: Jameson Lopp et al. Type: Informational; Requires: a TBD PQ
signature BIP that does not yet exist.
- Phase A (~160k blocks after activation): sends only to PQ address types.
- Phase B (~2 years later): ECDSA/Schnorr spends additionally require a
  quantum-safe **rescue protocol** based on knowledge asymmetry (e.g.
  hardened BIP-32 parent-key knowledge via ZK proof or commit/reveal);
  P2PK coins directed to Hourglass-style rules instead.
- Q-Migrate relationship: BIP-361 governs *consensus sunset*; MSE-1 governs
  *wallet-side migration execution*. MSE-1 takes no position on whether
  Phase B should ever activate and is designed to remain useful under
  voluntary migration, throttling, sunset-with-rescue, or permanent legacy
  access. That policy neutrality is deliberate differentiation, not evasion:
  the migration-safety problem exists under every variant.

## 3. SHRINCS / SHRIMPS / OP_CHECKSHRINCS — Blockstream Research
- SHRINCS (Nick, Dec 2025; OP_CHECKSHRINCS post, May 2026): stateful
  hash-based signatures. One public key, two paths: compact stateful path
  (324 B first signature under Dec-2025 parameters; ~580 B under the May-2026
  toy-proposal parameters — parameters are explicitly not final) and a
  stateless fallback (~4.3–5.7 KB). SHRIMPS adds a mid-size backup-device
  path (~3 KB, budget 1,000). Demonstrated on Liquid via Simplicity; a
  Bitcoin deployment needs a soft fork (Taproot extension, Taproot v2, or
  P2MR leaves). Published throughput modelling: SLH-DSA ≈0.36 TPS, SHRINCS
  compact up to ≈3 TPS (full-transaction model, 90-day average tx shape).
- Q-Migrate relationship: MSE-1 §6 adds what signature-scheme papers
  deliberately scope out — a *migration-level interlock* for stateful
  signers (counter monotonicity, budget, restored-device fallback mandate)
  with test vectors. If Blockstream adopts equivalent migration checks,
  MSE-1 should fold into their specification.

## 4. Hourglass V1/V2 — Beast & Casey (Apr 2025 / Feb 2026)
- Rate-limits P2PK spends: V1 one spend/block; V2 additionally ≤1 BTC net
  per block (excess must return to the original script). ~1.7M BTC in P2PK;
  unbounded liquidation could take hours, V2 stretches it to decades.
- Q-Migrate relationship: none competing. Hourglass constrains *legacy
  P2PK outflow rate*; MSE-1 is neutral to it. Note Hourglass is consensus
  policy and remains contested (plunge-protection objections on the list).

## 5. BitMEX Research — "Mitigating the Impact of the Quantum Freeze" (9 Feb 2026) ★
The two-transaction diagram circulated with this project (setup tx with
`OP_RETURN SHA256` commitment → 100 confirmations → recovery tx) is the
**Seed Phrase Commitment Method** from this report:
1. Setup tx spends unrelated PQ-safe funds, publishes
   `SHA256(seed-words ‖ derivation-path ‖ destination)` in `OP_RETURN`.
2. Recovery tx spends quasi-frozen legacy coins with a classical signature
   and puts `seed-words ‖ path ‖ destination ‖ setup-txid` in `OP_RETURN`.
Authors' own caveats: one-time use only; the seed is then public forever
(full wallet history linked); if the recovery tx is not confirmed within
~100 blocks, anyone (incl. censoring miners) can race-spend; heavy node
burden (incl. address-reuse history checks prune nodes cannot do); variants
also proposed: private-key commitment (worse), ZKP-of-seed (better privacy,
seed not revealed, reusable, but needs a soft fork + prover ecosystem).
**Q-Migrate verdict:** legitimate *post-freeze rescue* research under
BIP-361 Phase-B assumptions — a different problem from *pre-freeze voluntary
migration*. For migration, publishing a seed on-chain is strictly dominated
by simply sweeping to a PQ output with a normal spend. MSE-1 therefore
**forbids** secret-bearing evidence (`MSE-ERR-LEAK-01`) and never proposes
on-chain seed reveal. Credit: BitMEX's analysis of knowledge asymmetry and
the 100-block race window directly informs MSE-1's `UNKNOWN`/`CONFLICTED`
taxonomy.

## 6. PACTs — Dan Robinson (Paradigm), 1 May 2026
Provable Address-Control Timestamps: BIP-322 message + secret salt →
SHA-256 → timestamped via OpenTimestamps batching. Proves address control
*before* a cutoff without moving coins or revealing anything; pairs with a
later ZK proof for post-freeze rescue of non-seed wallets. No formal spec yet.
Q-Migrate verdict: complementary rescue-eligibility primitive; MSE-1's QMR
differs in purpose (migration evidence after a spend exists) and includes
chain genesis binding, which PACTs as described do not need. If PACTs
formalises a commitment format, QMR should reuse it rather than fork it.

## 7. Joint developer statement — 3 Dec 2026
Antoine Poinsot, Cory Fields, Greg Sanders, Jonas Nick, Matt Corallo,
Michael Ford, Murch, Pieter Wuille, Tim Ruffing: PQ signatures are now
"top priority"; draft proposals (signature scheme + Script integration + ≥1
new output type) targeted by **end of January 2027**, public review, adoption
by users. Signed as individuals. Trigger context: 2 Dec 2026 US government
statement on AI-assisted cryptanalysis findings (algorithms unspecified;
developers state no known concrete attack on Bitcoin).
Q-Migrate verdict: this is the mainline effort. Q-Migrate must not compete
with it on signature invention; its only defensible role is the
migration-safety/test-vector layer those drafts have not yet scoped.

## 8. Other surveyed work
NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA) — standardised baselines with
documented throughput collapse (≈0.5 / 0.36 TPS modelled). Academic/other
directions repeatedly named on the list: NAEST, lattice opcodes
(OP_CHECKSIG399-style proposals), block-wide signature aggregation / SNARKs,
hybrid-signature constructions. Community repos (e.g. presidiobtc/
bitcoin-quantum) already enumerate migration + legacy-policy options
including the timelocked-coin edge case (see §9).

## 9. Novelty verdict (what survives elimination)

| Q-Migrate claim | Status after elimination |
|---|---|
| New PQ signature algorithm | **Withdrawn** — never claimed |
| New output type | **Withdrawn** — BIP-360/360-family territory |
| Legacy freeze/throttle policy | **Withdrawn** — BIP-361/Hourglass territory; MSE-1 is policy-neutral |
| Seed/commit-reveal rescue | **Withdrawn** — BitMEX/PACTs territory; MSE-1 forbids secret reveal for migration |
| Deterministic, algorithm-agnostic migration-safety predicate with named error codes, runnable reference validator, and adversarial vectors (destination swap, downgrade, cross-network replay, stateful rollback, restored-device misuse, secret leakage, amount/expiry) | **Survives** — no surveyed work specifies this as a wallet/audit standard with conformance tests |
| Lifecycle state machine with first-class `UNKNOWN`/`CONFLICTED` + machine-checked invariants | **Survives** as specified here; wallets handle uncertainty implicitly today, without a shared taxonomy |
| QMR canonical receipt with genesis-hash chain binding | **Survives narrowly** — commit/reveal & PACTs commit to secrets/control; QMR commits to public migration facts only, single-chain-bound, hash != proof |

**Falsification criteria.** Publish any one of: (a) a prior MSE-equivalent
predicate + tests; (b) a wallet standard already mandating these checks;
(c) a demonstration that a check adds no safety beyond ordinary sighash/PSBT
verification by a correct wallet — and Q-Migrate merges that component away.

## 10. QOP — Quantum Occluded Pair (AvilaLabs, 15 Dec 2026)
Connor Avila et al., mailing-list post + Delving thread (t=3650): a new
consensus output type P2QOP (witness v3) committing to E (secp256k1 Schnorr
key whose pubkey is recovered from the signature, gated by a 16-byte secret
derived from W's seed) and W (stateful WOTS+C one-time keys at 128 bits, with
era/day-key trees and a dated-key restore mechanism), plus OP_CHECKSIGQOP.
Measured on regtest with a Bitcoin Core branch; Python reference + separate
Rust verifier. Q-Migrate verdict: a *consensus output/signature* proposal —
orthogonal to MSE-1's wallet/audit envelope, and if adopted, a natural
destination policy for MSE-1's registry. QOP's restore model (date-bounded
day keys) is the closest existing answer to the stateful-restore question
MSE-1 §6 raises; cross-reference added to MSE-1 discussions. Not a duplicate
of MSE-1/QMR (no migration predicate, receipt, or lifecycle taxonomy).

## 11. PSBT Fields for BIP 445 FROST Signing (Jean Pablo, 15 Dec 2026)
Draft BIP adding PSBT fields for FROST (following BIP 373 patterns for
public nonce/partial signature, key-path only), with a regtest reference
implementation. Q-Migrate verdict: complementary wallet plumbing for a
threshold classical scheme; relevant precedent that PSBT field standards
move through the same list-first process MSE-1 follows. No overlap with
MSE-1's post-quantum migration checks.

## 12. Mailing-list review by hunterinvariants (Dec 2026)
Thread: https://groups.google.com/g/bitcoindev/c/02OdmVVBJxA
- Q1 (novelty): BIP 174/370 cover parts of the PSBT workflow (BIP 174 leaves
  display of addresses/amounts/fees optional); BIP 361 covers legacy sunset
  and rescue spends; BIP 362 covers exposure classification with migration
  advice in its Appendix A. Reviewer found no equivalent migration
  predicate + receipt + lifecycle with shared conformance vectors —
  MSE-1's claimed gap survives this check.
- Q2 (lattice): HYBRID_AND -> PQ_ONLY removed from the monotonic table;
  now specified as an explicit policy change under a stated threat model
  (MSE-ERR-POL-03). Implemented with tests.
- Q3 (stateful signer): added reserve-before-release (STF-04, power-loss
  case) and sibling-restored-device (STF-05) rules with tests; coordinator-
  verifiable evidence specified, with the caveat that device attestation
  alone cannot establish cross-device state uniqueness.
- Q4 (form): keep independent draft/vectors for now; reviewer would support
  an Applications-layer Specification BIP once a second wallet/auditor
  implements and matches vectors (Informational if it remains guidance).
- Reorg lifecycle + QMR confirming-block hash (0x0B, "QMR2" domain)
  implemented and reviewer-verified against test vectors at f82b550;
  follow-up gaps (byte order, 0x0B binding statement, replaced-with-tx
  reorg event, paper Sec.8 wording) addressed in the subsequent commit.
