# BITCOIN Q-MIGRATE
## A Comprehensive Framework for Post-Quantum Security, Ownership Continuity, and Trustless Migration

**Version 0.2 · 15 December 2026 · Research specification**
Independent contributors — authorship to be confirmed by the submitting author.
Companion code/tests: this repository (`prototype/`, `formal-model/`, `test-vectors/`).
Licences: code MIT · documentation CC BY 4.0 · BIP draft BSD-2-Clause.

> **Status honesty:** Q-Migrate v0.2 is an independent research proposal. It is
> not a Bitcoin BIP, not implemented in Bitcoin Core, not audited, and carries
> no endorsement by any developer named in §2. Nothing here requests a
> consensus change.

### Abstract
Bitcoin's transition to post-quantum cryptography is usually framed as a
signature-algorithm replacement. This paper argues the harder, neglected
problem is the migration itself: moving existing UTXOs from elliptic-curve
authorization to post-quantum authorization in a way that is verifiable,
replay-proof, downgrade-proof, safe for stateful signers, and auditable
without any trusted party or custody. We propose **Q-Migrate**: the
*Migration Safety Envelope* (MSE-1), a deterministic, algorithm-agnostic
validation predicate with named error codes; the *Quantum Migration Receipt*
(QMR), a canonical domain-separated evidence record bound to one chain; and a
lifecycle state machine that treats `UNKNOWN` and `CONFLICTED` outcomes as
first-class results instead of forcing binary success claims. MSE-1 is
policy-neutral toward the contested legacy-coin questions (voluntary
migration, throttling, sunset-with-rescue, permanent legacy access) and
composes with BIP-360 (P2MR), BIP-361, Hourglass, SHRINCS/OP_CHECKSHRINCS,
BitMEX rescue research, and PACTs rather than competing with them. A runnable
reference validator, 38 adversarial tests, deterministic test vectors, and a
model-checked lifecycle accompany this paper. Central proposition: *a
cryptographic upgrade must protect not only the ability to spend Bitcoin, but
the continuity and verifiability of ownership throughout the transition.*

```
Your Keys. Your Coins. Your Migration. No Central Authority.
Verify Before Migration. Prove After Migration. Hold When Ownership Is Uncertain.
```

---

## 1. Executive problem statement
Bitcoin authorization rests on ECDSA/Schnorr over secp256k1. A
cryptographically relevant quantum computer running Shor's algorithm could
derive private keys from exposed public keys. That threat decomposes into
four distinct challenges, and a signature upgrade solves only the first:

| # | Challenge | Solved by a PQ signature alone? |
|---|---|---|
| 1 | Signature security for future spends | Yes, if adopted |
| 2 | UTXOs whose pubkeys are already exposed (P2PK, reused, P2TR) | No — owners must migrate *before* compromise |
| 3 | Fair, non-confiscatory treatment of legacy coins | No — a governance/consensus question |
| 4 | Operational safety of the migration act itself (wrong destination, downgraded policy, replayed proof, rolled-back signer state, false "done" reports) | **No — this paper's subject** |

Challenge 4 is not hypothetical even today: coordinator/PSBT destination
substitution, backup-restore state rollback (fatal for stateful PQ schemes),
cross-network proof replay, and wallets reporting success on broadcast are
present-tense failure modes that a PQ migration wave will amplify at scale.

## 2. Prior art — elimination, not admiration
Full matrix: `research/prior-art.md`. Summary of the terrain as of 15 Dec 2026:

- **BIP-360 (P2MR)** — output committing to a script-tree Merkle root with no
  exposed key-path pubkey; long-exposure resistance only, no PQ signatures.
- **BIP-361** — pre-announced legacy sunset: Phase A restricts sending *to*
  vulnerable types; Phase B requires a quantum-safe rescue protocol
  (knowledge-asymmetry based) for ECDSA/Schnorr spends; P2PK via Hourglass.
- **SHRINCS/SHRIMPS/OP_CHECKSHRINCS** (Blockstream Research) — compact
  stateful hash-based PQ signatures (~324 B first-signature under Dec-2025
  parameters; ~580 B compact / ~3 KB backup / ~4.3 KB fallback under the
  May-2026 toy proposal; parameters explicitly non-final), demonstrated on
  Liquid; Bitcoin deployment needs a soft fork. Published modelling:
  SLH-DSA ≈0.36 TPS vs SHRINCS compact up to ≈3 TPS.
- **Hourglass V2** — P2PK spends rate-limited to ≤1 BTC/block.
- **BitMEX Research (Feb 2026)** — post-freeze rescue via seed/private-key
  commit-reveal (the setup/recovery OP_RETURN diagram) and via ZK seed
  proofs. Authors themselves flag: one-time use, seed becomes public,
  100-block race/censorship window, node burden. Valid rescue research;
  strictly dominated *for migration*, where a plain sweep exists.
- **PACTs (Paradigm, May 2026)** — salted, timestamped address-control
  commitments (OpenTimestamps) for non-seed wallets; no formal spec yet.
- **3 Dec 2026 joint statement** (Poinsot, Fields, Sanders, Nick, Corallo,
  Ford, Murch, Wuille, Ruffing): PQ signature proposals — scheme + Script
  integration + new output type — targeted by end of January 2027, public
  review, adoption by users.

**Elimination verdict.** Q-Migrate withdraws any claim to: a new signature
algorithm, a new output type, a legacy-freeze/throttle policy, and
seed/commit-reveal rescue. What survives is narrower and, we argue, real:
(1) a deterministic migration-safety predicate with named errors and
conformance tests; (2) a lifecycle taxonomy with honest uncertainty states,
machine-checked; (3) a public-facts-only receipt bound to a single chain.
§13 states the falsification conditions under which we merge or withdraw.

## 3. Innovation thesis: the Migration Safety Envelope
```
MSE(U_s, U_d, A_s, A_d, P, ctx) = 1   if all MSE-1 checks pass
                                  0   otherwise (named error)
```
`U_s` source UTXO · `U_d` destination UTXO · `A_s` source authorization ·
`A_d` destination authorization policy · `P` required protection policy ·
`ctx` chain context. Nine checks — ownership, destination binding,
policy monotonicity, hybrid completeness, fail-closed algorithm registry,
stateful-signer interlock, replay/context (incl. genesis binding), amounts,
no-secret-leakage — are specified in `specification/mse-1.md` and implemented
in `prototype/qmigrate/mse.py`. The thesis is testable: *the systematic
combination yields migration behaviour that is more verifiable and more
robust than the ad-hoc checks correct wallets perform today, and it gives
incorrect wallets, coordinators, and auditors a shared language to fail in.*

## 4. Architecture: Q-MIGRATE / MSE-1
```mermaid
flowchart TD
    W["Bitcoin Wallet Layer<br/>legacy keys · PQ keys · recovery policy"] --> I["Migration Intent Layer<br/>source UTXO · destination commitment · fee policy"]
    I --> V["MSE Validation Engine<br/>ownership · binding · policy · PQ · stateful · replay"]
    V --> T["Bitcoin Transaction Layer<br/>standard transaction & consensus validation"]
    T --> E["Evidence & Audit Layer<br/>QMR · reproducible verification · wallet audit"]
```
Design rules: no central server, no admin key, no oracle, no ownership
certificate issuer, no private keys on-chain, receipts never replace
consensus verification, publication of this paper changes nothing on mainnet.

**Migration flow.** Legacy UTXO (classical signature) → ownership-preserving
migration transaction → Q-Migrate Receipt (cryptographic verification of
public facts only) → Quantum-Resistant UTXO (`PQ_ONLY` or `HYBRID_AND`).

## 5. Cryptography & algorithm agility
No algorithm is chosen here by fame. Candidates are compared on size,
verification/signing cost, assumptions, statefulness, standardisation, and
wallet fit (`benchmarks/README.md` reproduces published figures; no new
measurements are claimed). The registry is fail-closed and version-pinned;
changing it is a reviewed act. Hash-based ≠ automatically safe: security
levels and parameters must be reviewed per scheme.

**Hybrid authorization** (studied, not mandated):
```
Authorize = ClassicalValid ∧ PQValid
```
Three distinct patterns: `PQ_ONLY` (future protection), `HYBRID_AND`
(simultaneous classical+PQ), and the classical-signed `migration path` into
a PQ destination. Hybrid-AND's costs (loss-of-either-key bricking, size,
single-device compromise of both keys, classical component not made
quantum-safe) are why MSE-1 enforces completeness and monotonicity but
never mandates hybrid.

## 6. Threat model (summary; full text `research/threat-model.md`)
Adversaries: quantum (long/short exposure), malicious coordinator,
compromised device, censoring miner, supply-chain attacker, replay and
downgrade attackers. Attacks A1–A6 (destination substitution, cross-network
replay, silent downgrade, stateful reuse, quantum front-running, secret
leakage through evidence) map one-to-one onto MSE error codes and tests.
Explicit non-claims: MSE-1 does not protect already-stolen keys, malware-
controlled devices, keyless owners, or UTXOs with no valid spend proof;
and no receipt can undo a completed quantum key recovery.

## 7. Legacy ownership: the dilemma MSE-1 refuses to "solve"
Four legacy classes must not be conflated (active owner who hasn't upgraded;
exposed-key owner; key-lost owner; deceased owner; dormant-but-intact owner;
and — often missed — **time-locked UTXOs that cannot migrate before expiry**).
The chain cannot distinguish a sleeping owner from a lost key, so:
```
NoActivity ≠ LostOwnership
```
MSE-1 v0.2 therefore proposes **voluntary migration only** and *no*
freeze/confiscation/redistribution — while stating plainly that voluntary
migration alone may prove insufficient if a CRQC arrives early. That tension
belongs to the BIP-361/Hourglass debate; MSE-1 is engineered to remain valid
under any of its outcomes.

## 8. Lifecycle state machine
`DISCOVERED → PREPARED → AUTHORIZED → BROADCAST → CONFIRMED → VERIFIED →
RECONCILED`, plus `REJECTED`, `UNKNOWN`, `CONFLICTED` (`specification/
state-machine.md`). Core rule: **BROADCAST ≠ CONFIRMED ≠ VERIFIED ≠
RECONCILED.** Users are told "migrated" only at `RECONCILED`, and even
then `RECONCILED` is not terminal: a reorg can withdraw completion.
Old-key retirement is a separate explicit recovery-policy decision (with
the wallet's confirmation-depth policy), never implied by `RECONCILED`
alone. All 10 states and the confirmation/verification/reorg invariants
are BFS-model-checked (`formal-model/`: 26,322 paths explored, all
invariants hold).

## 9. Verification & validation
Each security claim maps to a reproducible test (`prototype/test_qmigrate.py`,
38 tests, all passing at v0.2): valid PQ & hybrid migrations; destination
substitution; PQ→classical downgrade; incomplete hybrid; unknown/old
algorithm; intent replay; cross-network (genesis) replay; expiry; signer
rollback; budget exhaustion; restored-device compact-path misuse;
seed-in-evidence rejection; over-amount; unsigned source; QMR determinism,
binding (incl. confirming-block hash), tamper detection and v1 rejection;
byte-order (internal vs RPC display); HYBRID_AND→PQ_ONLY explicit-policy-
change gating; stateful reservation-before-release and sibling-restore
cases; signer-attestation sequence checks incl. cross-device clone
detection; standalone-verifier vector reproduction; lifecycle illegal
jumps, UNKNOWN recovery, competing-spend
conflict, and reorg withdrawal/re-reconciliation (orphaned, competing,
and replaced-with-tx variants). Acceptance targets for a research prototype —
100% rejection of the designed negative cases, deterministic vectors,
zero secret leakage *in the tested set* — are met by construction here and
must not be over-generalised beyond the test set. Roadmap to production
grade: Bitcoin Core Regtest harness, fuzzing (LibFuzzer/AFL++), sanitizers,
Wycheproof-style vectors where applicable, TLA+/Alloy cross-checks,
differential testing across independent implementations. Testnet/signet
trials only after a reviewable reference design exists.

## 10. Performance context
Published signature sizes range from 64 B (Schnorr) through SHRINCS compact
hundreds of bytes to SLH-DSA ≈7.9 KB, with modelled full-transaction
throughput from ≈6.5 TPS (Schnorr baseline) down to ≈0.36 TPS (SLH-DSA) and
up to ≈3 TPS (SHRINCS compact) in Blockstream's model. MSE-1 adds no
signature bytes of its own (QMR is off-chain); its cost is local hashing
and bookkeeping. `benchmarks/README.md` separates published numbers from
our illustrative arithmetic and labels the difference.

## 11. Implementation roadmap (gated, honest)
- **Days 1–15 (done in v0.2 skeleton):** prior-art elimination, threat model.
- **Days 16–30:** MSE-1/QMR/state-machine specifications ← this release.
- **Days 31–50:** independent prototype ← Python reference validator here;
  Regtest harness is future work, not claimed.
- **Days 51–70:** independent security review (external; not self-certified).
- **Days 71–90:** public research release: mailing-list + Delving Bitcoin
  vetting, then — only if the community sees a gap — a BIPs-repository PR
  for an Applications/Informational BIP. The 90-day frame is a target for a
  *reviewable research release*, not a promise of consensus readiness.

## 12. Outreach plan
Correct doors, in order (BIP-2/BIP-3; Bitcoin Core CONTRIBUTING): (1) this
repository's issues/discussions; (2) Delving Bitcoin protocol-design post;
(3) bitcoindev mailing list idea-vetting thread; (4) `bitcoin/bips` PR with
the draft in `bip-draft/` after list discussion. Drafts for (2)–(4) are in
`docs/outreach/`. We ask reviewers for attacks, not adoption or investment.

## 13. Falsification & merge conditions (self-imposed)
We will merge into, or withdraw in favour of, prior work upon any of:
(a) a prior MSE-equivalent predicate+tests; (b) an existing wallet standard
already mandating these checks; (c) proof a check adds nothing beyond
correct sighash/PSBT verification. We do not claim an invented PQ algorithm,
do not request consensus changes before need is proven, do not ignore prior
authors, do not assert security without reproducible tests, and do not
propose confiscating legacy coins under a safety banner.

## 14. Limitations (v0.2)
Prototype signatures are simulation MACs, not cryptography; single-source
UTXO form (multi-input is a specified generalisation); device trusted-
display and malware resistance are implementation duties outside MSE-1;
QMR off-chain placement leaves availability to wallets/auditors; legacy
policy, algorithm choice, and any consensus PQ path remain open community
decisions this paper does not pre-empt. Full list: `docs/limitations.md`.

## 15. References (starting set)
BIP-360 · BIP-361 · BIP-2/BIP-3 (process) · Blockstream Research,
*OP_CHECKSHRINCS* (May 2026) & SHRINCS paper (Dec 2025) · Hourglass V2
(Beast & Casey, Feb 2026) · BitMEX Research, *Mitigating the Impact of the
Quantum Freeze* (Feb 2026) · PACTs (Robinson, May 2026) · Joint PQ
prioritisation statement (3 Dec 2026, bitcoindev) · NIST FIPS 204/205.

## 16. Decision
Q-Migrate's contribution is deliberately unglamorous and therefore durable:
make the Bitcoin PQ migration **verifiable, replay-proof, downgrade-proof,
state-safe, and honestly uncertain** — with no central authority and no
confiscation. If the January-2027 drafts adopt an equivalent envelope,
Q-Migrate's tests and taxonomy should fold into them; that outcome is a
success, not a defeat. *Bitcoin must evolve its cryptography without
surrendering ownership, decentralisation, or verifiability.*
