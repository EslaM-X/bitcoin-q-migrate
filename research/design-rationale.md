# Design Rationale

## Why a wallet/audit envelope, not a consensus proposal

Consensus changes in Bitcoin need overwhelming, durable agreement and years.
The January-2027 developer drafts will fight over signature scheme, opcode,
and output type — rightly. None of those fights needs to block standardising
*how a wallet proves it migrated safely*, and a voluntary Applications-layer
standard can be adopted by wallets/exchanges/custodians independently,
immediately, and reversibly. If a future consensus PQ path arrives, MSE-1
checks port unchanged (only the algorithm registry grows). Designing the
envelope to be **policy-neutral** (compatible with voluntary migration,
Hourglass throttling, BIP-361 sunset-with-rescue, or permanent legacy
access) is what makes it adoptable before the community settles the
politically hard parts.

## Why SHA-256 and plain data structures

Following Satoshi's engineering instinct — the best primitive is the one
already securing the system. QMR uses only SHA-256 (already trusted for
PoW, Merkle trees, addresses) with domain separation (`"QMR2"`), TLV
canonical encoding, and fixed-width integers. No new assumptions, no ZK
machinery, no trusted setup. Where ZK/commit-reveal rescue is genuinely
needed (post-freeze, knowledge-asymmetry cases), Q-Migrate defers to
BIP-361-direction research instead of absorbing it.

## Why hybrid AND is studied but not mandated

`Authorize = ClassicalValid ∧ PQValid` defends against a classical attacker
who obtains the PQ key, and against a quantum attacker who obtains the
classical key — but (a) it does not make the classical component
quantum-safe, (b) losing either key bricks the UTXO absent a recovery path,
(c) sizes/footprints grow, and (d) a single compromised device holding both
keys gains nothing from the AND. Hence three distinct policies
(PQ-only, Hybrid-AND, classical→PQ migration path) with a monotonicity
lattice, chosen per-output by the owner, never silently downgraded.

## Why `UNKNOWN` is a feature

Most wallet bugs in irreversible operations come from treating an
unobserved outcome as success ("broadcast ⇒ done"). CoreGuard-style
discipline — *verify before, prove after, hold when uncertain* — is applied
to the lifecycle: keys are not deleted, backups not rotated, and users not
told "migrated" until `RECONCILED`. `UNKNOWN` gives UIs and support desks a
truthful, recoverable state instead of forcing a binary lie.

## Alternatives considered and rejected

- **On-chain QMR in OP_RETURN:** wastes block space, leaks linkage, needs
  consensus/standardness changes. Rejected for v0.2; receipts are off-chain.
- **New blockchain/registry for receipts:** centralisation & bootstrapping
  cost; receipts are reconstructible from the migration tx itself.
- **Mandating one PQ algorithm (e.g. SHRINCS-only):** the choice is rightly
  contested (throughput vs assumptions vs standardisation); a registry with
  fail-closed review beats a premature pick.
- **Seed-reveal commit/reveal for migration:** see prior-art §5 — dominated
  by a plain sweep pre-freeze and catastrophic for privacy.
- **Freeze-first messaging:** confiscation-adjacent framing would (rightly)
  trigger "today quantum, tomorrow sanctions" objections and poison the
  genuinely useful safety work bundled with it.
