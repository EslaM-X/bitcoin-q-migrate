# Draft — bitcoindev mailing list (send only after Delving post; per BIP-2/3)
# Replace bracketed items. Do NOT send before the repository is public.

Subject: [bitcoindev] Idea vetting: MSE-1, a migration-safety envelope for post-quantum Bitcoin migration

Hello Bitcoin developers,

I am seeking vetting — explicitly not adoption — for an independent research
idea called Q-Migrate, which addresses the operational migration of existing
UTXOs to post-quantum authorization.

I have reviewed BIP-360 (P2MR), BIP-361 (legacy sunset), Blockstream's
SHRINCS/OP_CHECKSHRINCS research, Hourglass V2, BitMEX Research's
commit/reveal and ZK-seed rescue proposals, and PACTs. I do not claim a new
signature scheme, output type, or legacy policy — the January-2027 drafts
announced on 3 Dec 2026 are the right vehicle for those, and this idea is
designed to compose with them.

The narrow gap I believe remains uncovered is a wallet/audit-layer standard
for the migration transaction itself, which I call MSE-1 (Migration Safety
Envelope): a deterministic, algorithm-agnostic predicate with named error
codes covering destination binding (coordinator substitution), policy
monotonicity (no silent PQ→classical downgrade), a fail-closed version-pinned
algorithm registry, a stateful-signer interlock (counter rollback and
restored-device fallback misuse — acute for SHRINCS-style schemes), replay
binding to chain genesis, and a rule that evidence must never contain secret
material. It is paired with an off-chain canonical receipt (QMR:
SHA256("QMR1" || CanonicalEncode(E))) and a lifecycle state machine in which
UNKNOWN and CONFLICTED are first-class outcomes, because BROADCAST does not
imply CONFIRMED and CONFIRMED does not imply VERIFIED.

Reference materials (public repository, MIT code / CC BY 4.0 docs):
- Paper: Q-Migrate v0.2
- Prior-art elimination matrix, including explicit falsification conditions
- threat model, specifications, Python reference validator, 23 adversarial
  tests, deterministic vectors, BFS model-checker for lifecycle invariants

My specific questions for the list:
1. Is there prior work (BIP, wallet standard, PSBT guidance) already specifying
   an equivalent migration predicate + conformance tests? If so, I will merge
   into it or withdraw the duplicate parts.
2. Is the policy-monotonicity lattice (CLASSICAL_ONLY < HYBRID_AND < PQ_ONLY
   for downgrade purposes) the right partial order, particularly HYBRID_AND
   → PQ_ONLY?
3. For stateful schemes, is the interlock (durable counter + mandatory
   stateless fallback after restore) sufficient, or does the signer model
   need attestation MSE-1 lacks?
4. Would an Applications/Informational BIP for the envelope (no consensus
   change) be welcome after list discussion, or should this remain an
   independent wallet standard?

I am not requesting code inclusion in Bitcoin Core, investment, or
endorsement — only critical review of whether the claimed gap is real.

Best regards,
EslaM-X <[SET-YOUR-REAL-EMAIL-BEFORE-SENDING]>
