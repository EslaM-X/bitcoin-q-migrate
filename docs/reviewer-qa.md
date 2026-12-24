# Reviewer Q&A — be able to defend every answer (study notes)

Use this to prepare for editor/reviewer questions. Know the *why*, not just
the words. If you cannot explain a line, ask for changes to the spec instead
of bluffing — reviewers reward that honesty.

## Why a wallet/audit layer, not a consensus proposal?
Consensus PQ choices (scheme, opcode, output type) are contested and belong
to the Jan-2027 drafts (BIP-360 family, SHRINCS). MSE-1 standardises the
*migration act itself* — destination binding, downgrade prevention, replay
binding, stateful-signer safety, lifecycle honesty — which is needed under
every consensus outcome and can be adopted voluntarily today. That is why
it is Applications-layer and requests no fork.

## Why not just rely on sighash + PSBT display (BIP 174/370)?
BIP 174 leaves display of addresses/amounts/fees optional, and PSBT has no
migration predicate, receipt format, or shared failure taxonomy. MSE-1 adds
named error codes, genesis-bound replay protection, a policy lattice, a
stateful interlock, and conformance vectors — the parts a correct wallet
currently improvises alone. (Independent review on bitcoindev already
checked BIP 174/370/361/362 and found no equivalent bundle.)

## Why is HYBRID_AND -> PQ_ONLY not monotonic?
If the PQ scheme fails while classical secp256k1 still holds, HYBRID_AND
still requires a classical signature; PQ_ONLY drops that protection. So it
is an explicit policy change under a stated threat model (POL-03), not a
silent upgrade step.

## Why is RECONCILED not terminal?
A reorg can replace the confirming block. If it becomes unavailable, the
receipt bound to it is stale: completion is withdrawn to UNKNOWN (or
CONFLICTED if a competing spend confirms). If the replacement block does
contain the tx, still re-verify and issue a fresh receipt bound to the new
block hash (0x0B). Key retirement is a separate explicit recovery-policy
decision — RECONCILED alone never justifies discarding the last recovery
path, because the reorg can resurrect the source output.

## Why internal byte order for QMR hashes?
One order everywhere (0x02/03/09/0B): internal = serialized header order.
RPC display hex (getblockhash, getrawtransaction) is the reverse and must
be reversed byte-wise. The published vector stores internal order and
lists the display form alongside, and the standalone verifier checks both.

## Why must 0x0B bind height AND inclusion?
Height alone survives a same-height reorg with a different block. The
auditor needs to check the exact observed block (0x0B) is on the active
chain at height 0x0A *and contains* tx 0x09. Confirmation depth stays a
local wallet policy; binding is not policy.

## Why attestation if it cannot prove uniqueness?
QMATT1 makes violations *detectable*: per-device rollback (ATT-06),
intra-record rollback (ATT-01), missing durable reservation (ATT-03),
and the same counter from two devices (ATT-05, clone reuse). It cannot
prove a cloned device will not reuse state — that is why sibling/restored
uncertainty forces the stateless fallback. Attestation complements the
fallback rule; it never replaces it.

## Why QMR off-chain and optional?
On-chain receipts would spend block space and force source↔destination
linkage on everyone. Off-chain, anyone with the receipt + chain data can
re-derive and audit it; losing a receipt loses audit convenience, never
funds (the tx itself remains on-chain). The hash is not a signature and
proves no ownership by itself — Bitcoin spend rules do.

## Why no seed-reveal recovery (BitMEX-style OP_RETURN)?
That is post-freeze rescue research. For voluntary migration a plain sweep
dominates it, and publishing a seed links the wallet's entire history,
works only once, and opens a race/censorship window. MSE-1 forbids
secret-bearing evidence outright (LEAK-01).

## Why UNKNOWN as a first-class state?
Because BROADCAST ≠ CONFIRMED ≠ VERIFIED ≠ RECONCILED. Wallets that claim
success on broadcast delete keys/rotate backups too early — exactly the
failure a reorg or competing spend punishes. UNKNOWN is safer than a
confident wrong answer, and recoverable.

## Why Layer 0 for PSBT and not a new 0xFC key type?
BIP-174 explicitly restricts `0xFC` proprietary keys to internal processes and
forbids giving them public meaning in a specification. So `specification/psbt-mapping.md`
derives every MSE-1 input from **standard** PSBT fields (unsigned tx, witness
UTXO, amount difference) plus the owner's out-of-band intent and chain context.
The `QMIGRATE-EXP` `0xFC` keys in `test-vectors/psbt-example.json` are labelled
experimental/non-standard; if embedded intent metadata is needed, a dedicated
key type must be registered by amending BIP-174 after implementation experience.

## What is done and what is NOT done yet — say it plainly
**Done:** independent Rust (zero external crates) and Go (stdlib only)
conformance verifiers plus a pure-JS offline demo engine — four implementations
matching the published QMRHash and all 29 negative vectors; machine-readable
`negative.json`; deterministic TLV/MSE/lifecycle fuzzing; BIP-174 Layer-0 PSBT
mapping; a REAL `bitcoind -regtest` harness proving reorg → `UNKNOWN` → fresh
receipt → `CONFLICTED` on competing spend; exhaustive bounded lifecycle
invariant checking (I1–I9, all asserted).

**Not done:** no assigned BIP number (`bitcoin/bips#2434` awaits editor review);
no production PQ cryptography (all algorithm-layer signatures are simulation
MACs); no production wallet implementation (wallet implementation remains the
open invitation, repo issue #5); legacy policy (BIP 361/Hourglass) deliberately
untouched. Naming limits first is what earns reviewer trust.

## One-line thesis if asked "why should this exist?"
Migration is the moment funds are most likely to be lost to substitution,
downgrade, replay, rollback, or false completion — MSE-1 makes that moment
verifiable, testable, and honest without trusting any wallet or coordinator.
