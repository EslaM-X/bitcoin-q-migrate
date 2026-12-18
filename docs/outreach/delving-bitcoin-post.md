# Draft — Delving Bitcoin post (Protocol Design category)

**Title:** Q-Migrate / MSE-1: a migration-safety envelope for Bitcoin's post-quantum transition (research, comments requested)

**Body:**

Following the 3 Dec 2026 joint statement prioritising post-quantum
signatures, I have been working on the piece *around* the signature schemes:
how an owner actually migrates an existing UTXO safely, and how anyone can
verify afterwards that the right migration happened — without trusting the
wallet, coordinator, or exchange that performed it.

The proposal, **Q-Migrate**, is deliberately narrow. It does not compete with
BIP-360, BIP-361, SHRINCS/OP_CHECKSHRINCS, Hourglass, or the January-2027
drafts. It adds an algorithm-agnostic wallet/audit layer:

**MSE-1** — a deterministic predicate
`MSE(U_s, U_d, A_s, A_d, P, ctx) = 1` iff nine checks pass: ownership
authorization, destination binding, policy monotonicity (no silent downgrade;
`Authorize = ClassicalValid ∧ PQValid` is enforced for HYBRID_AND but never
mandated), fail-closed version-pinned algorithm registry, stateful-signer
interlock (counter rollback / restored-device-must-use-fallback — the misuse
mode SHRINCS-type schemes must survive in real wallets), replay/context
binding **including chain genesis hash** (rejects regtest→mainnet evidence
replay), amount sanity, and no-secret-leakage. Each failure has a named code
shared by wallets, auditors, and support desks.

**QMR** — `QMRHash = SHA256("QMR2" ‖ CanonicalEncode(E))` over public
migration facts only (source outpoint, destination commitment, policy, algo
version, txid, height, genesis). A hash is not a signature; ownership proof
remains Bitcoin's spend rules. Off-chain and optional in v0.2 — no block
space requested.

**Lifecycle** — `DISCOVERED → PREPARED → AUTHORIZED → BROADCAST → CONFIRMED →
VERIFIED → RECONCILED`, with `REJECTED`/`UNKNOWN`/`CONFLICTED` first-class.
**BROADCAST ≠ CONFIRMED ≠ VERIFIED**: source keys are not retired and users
are not told "migrated" on broadcast. Invariants are BFS-model-checked.

Two deliberate non-positions, stated up front:
1. **No legacy policy.** `NoActivity ≠ LostOwnership`. MSE-1 is compatible
   with voluntary migration, Hourglass throttling, BIP-361 sunset-with-rescue,
   or permanent legacy access, and proposes no freeze/confiscation.
2. **No on-chain secret reveal for migration.** BitMEX's commit/reveal rescue
   (setup tx → 100 confirmations → recovery tx revealing seed in OP_RETURN)
   is post-freeze rescue research; for pre-freeze migration a plain sweep
   dominates it, and publishing a seed links the wallet's whole history and
   opens a race/censorship window. MSE-1 rejects secret-bearing evidence.

Artifacts: full paper (v0.2), prior-art elimination matrix with explicit
falsification/merge conditions, threat model, specifications, a stdlib-only
Python reference validator with a 27-case adversarial suite (destination
substitution, downgrade, cross-network replay, signer rollback, restored-
device misuse, seed leakage…), deterministic test vectors, and the model
checker. Prototype signatures are simulation MACs — labelled as such.

**Questions for reviewers:**
1. Where does this duplicate existing drafts/wallet practice?
2. Is the monotonicity lattice right (esp. HYBRID_AND → PQ_ONLY)?
3. Is the stateful interlock sufficient for realistic hardware-wallet backup/restore flows?
4. Should this mature into an Applications/Informational BIP, or stay an independent wallet standard?

Critique is the requested contribution; prior-art pointers are especially valuable.
