# Threat Model — MSE-1 (normative for specification/mse-1.md)

## Adversaries

| Adversary | Capability | MSE-1 response |
|---|---|---|
| Quantum attacker (long exposure) | Derives privkeys from exposed pubkeys offline | MSE cannot help post-compromise; motivates pre-CRQC migration + genesis-bound intent expiry |
| Quantum attacker (short exposure) | Derives key from mempool reveal, races owner | `UNKNOWN`/`CONFLICTED` handling; never mark migrated on broadcast; fee/competing-spend procedure |
| Malicious/compromised coordinator (PSBT creator, exchange desk, co-signer UI) | Swaps destination, amount, policy in the tx being signed | Destination binding check vs owner-confirmed intent (`MSE-ERR-BIND-01`) |
| Compromised device / malware | Alters intent display, steals keys, rolls back signer state | MSE assumes intent was shown on a trusted path; stateful interlock (`STF-*`); residual risk stated in limitations |
| Malicious miner | Censors/delays migration tx during a race window | `UNKNOWN` state, rebroadcast/RBF procedure; no trust assumed |
| Supply-chain attacker | Malicious crypto library | Fail-closed algorithm registry; reproducible vectors; independent implementations required before reliance |
| Replay attacker | Reuses a valid migration proof on another chain/context | Genesis-hash binding + single-use intent IDs (`RPL-*`) |
| Downgrade attacker | Tricks wallet into CLASSICAL_ONLY destination | Policy monotonicity lattice (`POL-01`) |

## Attacks in detail

**A1 Destination substitution.** Signature covers all outputs in real
Bitcoin sighash, so a swapped destination invalidates signatures — *if*
the signer verifies against the displayed intent. Coordinator attacks on
PSBT workflows exploit signers who never compare. MSE-1 makes the comparison
a named, tested check.

**A2 Replay.** A migration receipt/intent valid on regtest/testnet (or a
future fork) must be worthless on mainnet. Bitcoin txids already bind
inputs, but off-chain evidence (QMR) has no such binding — hence field
`genesis_hash` in the canonical encoding.

**A3 Downgrade.** "Hybrid" marketing can hide a classical-only destination.
Enforced via the monotonicity lattice in the validator, and ultimately via
the destination script/policy itself under future consensus rules (MSE-1 is
the wallet-layer precursor, not a substitute).

**A4 Stateful reuse.** Restoring a backup rolls a SHRINCS-style counter
back; reusing one-time state can leak the key. A restored device must be
forced onto the stateless fallback path — enforced (`STF-03`) and tested.
Software wallets that cannot keep state must not offer compact paths.

**A5 Quantum front-running.** Once Shor-capable, an attacker seeing a
migration spend in mempool can derive the key and outbid. No receipt fixes
this. Mitigations are operational (migrate early, fee policy, private relay
where available) and consensus-level (future PQ spending paths remove the
exposed-key spend entirely). MSE-1's contribution is honest state labelling:
a broadcast migration under short-exposure conditions is `UNKNOWN` until
confirmed, never "safe".

**A6 Secret leakage through evidence.** Any scheme publishing seed/key
material (BitMEX-style OP_RETURN reveal) converts a one-time rescue into a
permanent wallet-history disclosure and a race window. MSE-1 forbids
secret-bearing evidence fields outright; the reference validator rejects
them by key name, and real implementations must scan values, not just keys.

## Out of scope / residual risk

Stolen keys, broken hash functions, a malicious hardware wallet firmware,
coerced owners, and economic attacks (fee spikes during mass migration) are
real but not solved by MSE-1. See `docs/limitations.md`. MSE-1 claims only:
*if* the owner's intent and keys are intact, the migration that gets
signed, broadcast, and later reported is the migration the owner chose —
or the wallet says so, loudly, with a named error.
