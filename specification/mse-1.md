# MSE-1 — Migration Safety Envelope (specification v0.2)

Let `U_s` = source UTXO, `U_d` = destination UTXO, `A_s` = source
authorisation, `A_d` = destination authorisation policy, `P` = required
protection policy, `ctx` = chain context (network, genesis hash, height).

```
MSE(U_s, U_d, A_s, A_d, P, ctx) = 1   iff all checks MSE-1..9 pass
                                   0   otherwise, with named error codes
```

This is a *wallet/audit-layer* predicate, not Bitcoin Script. It must be
evaluated (a) before signing, (b) before broadcast, (c) again after
confirmation against on-chain data. **Fail closed:** any check not
understood is a failure.

| # | Check | Error codes | Requirement |
|---|---|---|---|
| 1 | Ownership authorization | `MSE-ERR-OWN-01` | `A_s` validly authorizes spending `U_s` under the rules in force for `U_s`. |
| 2 | Destination binding | `MSE-ERR-BIND-01` | The destination covered by `A_s` (scriptPubKey, amount, policy, algo) equals the owner-confirmed `U_d` commitment. |
| 3 | Policy monotonicity | `MSE-ERR-POL-01` | Transition `P(U_s) → P(U_d)` is allowed by the lattice in §4. PQ-only → classical is forbidden. |
| 4 | Hybrid completeness | `MSE-ERR-POL-02` | `HYBRID_AND` requires classical **∧** PQ authorisations; neither alone suffices. |
| 5 | PQ algorithm registry | `MSE-ERR-ALG-01/02` | `algo_id` present in the reviewed registry at ≥ minimum version. Unknown ⇒ reject. |
| 6 | Stateful-signer interlock | `MSE-ERR-STF-01/02/03` | Counter strictly increases, budget not exhausted, restored device ⇒ stateless fallback path only. (§6) |
| 7 | Replay / context | `MSE-ERR-RPL-01/02/03` | Intent ID single-use; unexpired; genesis hash matches the chain being audited. |
| 8 | Amounts | `MSE-ERR-AMT-01` | `0 < amount(U_d) + fee ≤ amount(U_s)` (multi-input generalisation: sums). |
| 9 | No secret leakage | `MSE-ERR-LEAK-01` | Evidence/receipt material contains no seed, mnemonic, private key, xpriv, entropy, or backup secret — by key **and** by value scan. |

Reference implementation: `prototype/qmigrate/mse.py` (`MSEValidator`).
Conformance: all vectors in `prototype/test_qmigrate.py` + `test-vectors/`.

## 1. Ownership authorization
Authorisation is verified exactly as Bitcoin verifies it for `U_s` today
(or under the future PQ/hybrid rules for `U_d` when spending onward).
MSE-1 adds no new trust in authorisation — it *consumes* Bitcoin's verdict
and binds it to checks 2–9. A receipt never substitutes for this check.

## 2. Destination binding
`destination_commitment = SHA256("QMDEST1" ‖ len(spk) ‖ spk ‖ amount(u64be)
‖ policy ‖ "|" ‖ algo_id ‖ "|" ‖ algo_version(u16be))`.
The signer/viewer MUST compare this commitment (or its human-readable
rendering: address, amount, policy label) against the signed transaction.
Any mismatch — including amount or policy substitution — is `BIND-01`.

## 3. Evaluation order, aggregation and fail-closed semantics

Checks MUST be evaluated in the order 1..9 shown in the table above, and all
failing checks MUST be reported (not short-circuited on the first failure), so
that two conforming implementations produce identical `errors[{code, check,
detail}]` arrays for the same input. `test-vectors/negative.json` pins this
order for every named error code.

Two exceptions are normative:

1. **Chain-binding short-circuit (`MSE-ERR-RPL-03`):** in the
   post-confirmation audit (`evaluate_on_chain`), a genesis hash mismatch
   returns `RPL-03` alone and does not proceed to the remaining checks. A
   receipt from another network/fork is not interpretable under this chain's
   predicate.
2. **Fail closed:** any unknown algorithm, unknown QMR field id, unsupported
   QMR version, malformed TLV, missing signer guarantee, or unrecognised
   lifecycle event is a rejection — never a skipped check or a default pass.

Check 6 (stateful-signer interlock) is evaluated only when `algo_id` resolves
to a stateful entry in §5 **and** signer state is present. A stateful algorithm
with missing signer state is treated as failing closed by the wallet before
`AUTHORIZED`.

## 4. Policy monotonicity lattice

| From \\ To | CLASSICAL_ONLY | HYBRID_AND | PQ_ONLY |
|---|---|---|---|
| CLASSICAL_ONLY | allowed | allowed | allowed |
| HYBRID_AND | **forbidden** | allowed | **not monotonic** (explicit policy change only) |
| PQ_ONLY | **forbidden** | **forbidden** | allowed |

Rationale: under a quantum attacker, HYBRID_AND's security equals its PQ
component; under a classical attacker it adds defence-in-depth at the cost
of a second key that must survive. HYBRID_AND → PQ_ONLY is therefore **not**
a monotonic transition: if the PQ scheme fails while the classical scheme
still holds, HYBRID_AND still requires a valid classical signature and
PQ_ONLY drops that protection. It is permitted only as an **explicit policy
change** — an explicit owner action recorded in the intent together with a
stated threat model (`MSE-ERR-POL-03` otherwise) — never as a silent
monotonic step. PQ_ONLY remains terminal for monotonic moves.

## 5. Algorithm registry (initial, review-required)

`SLH-DSA-128s`, `SLH-DSA-128f`, `ML-DSA-65`, `SHRINCS`, `SHRIMPS`
(families/parameter notes in `benchmarks/README.md`). Inclusion means
"eligible for MSE-1 evaluation", never "approved for Bitcoin consensus".
Registry changes require: published parameter set, independent review,
interoperable test vectors, and a version bump — never a silent wallet
update. Parameter sets are pinned by `algo_version`.

## 6. Stateful-signer interlock

For stateful schemes the signer MUST attest, per signature:
`counter` (value consumed), `last_seen_counter` (durable high-water mark),
`budget`, `device_restored` (seed loaded into a new device), `path`
(`compact`|`fallback`), `reserved_before_release` (counter durably reserved
**before** the signature is released), and `sibling_restored` (a second
device restored/cloned from the same backup may exist). MSE-1 requires:
`counter > last_seen_counter`, `counter < budget`,
`device_restored ⇒ path == fallback`,
`path == compact ⇒ reserved_before_release` (`MSE-ERR-STF-04`: power loss
between reservation and release merely burns a counter value — safe;
releasing without durable reservation is not), and
`path == compact ⇒ ¬sibling_restored` (`MSE-ERR-STF-05`: when a restored or
cloned sibling cannot be ruled out, uniqueness is unestablished and the
stateless fallback MUST be used). Whenever any guarantee is missing, the
fallback path is mandatory. A coordinator that needs evidence can verify
the attested fields (device identity/number, counter monotonicity per
device, restored/sibling flags, path) signature-by-signature;
**device attestation alone does not establish that two restored devices
cannot reuse signer state** and MUST NOT be treated as a substitute for
the fallback rule.
Rationale: backup/restore rollback is the known catastrophic misuse mode
of stateful hash-based signing (see SHRINCS design notes). Stateless
schemes skip this check. Software wallets unable to guarantee durable
monotonic state MUST NOT offer compact stateful paths. The per-signature
evidence record coordinators verify (including cross-device clone
detection, ATT-05) is specified in `signer-attestation.md` (`QMATT1`).

## 7. Replay / context
Each intent carries a 32-byte single-use `intent_id`, `expires_at_height`,
and the chain `genesis_hash`. Validators MUST persist consumed intent IDs
per wallet/auditor until expiry + confirmation margin, and MUST reject
evidence whose genesis hash differs from the audited chain (this rejects
regtest→mainnet and fork replays of off-chain receipts).

## 8. Amounts
Single-source form shown; multi-input migrations generalise by summation
and MUST also bind the full input set in the intent (no partial-input swap).

## 9. No secret leakage
Evidence fields are an allow-list (QMR fields only). Deny-list scanning is
defence-in-depth: implementations MUST reject evidence containing
seed/mnemonic/key material under any field name. **Publishing a seed or
private key on-chain is never an MSE-1 migration mechanism.**

## Reorg audit (post-confirmation)
On-chain re-evaluation MUST check that the receipt's confirming block hash
(QMR field 0x0B) is still on the active chain and contains the migration
transaction. If it is orphaned: retain the receipt for audit, withdraw
completion (`UNKNOWN`, or `CONFLICTED` if a competing spend confirms), and
require fresh verification plus a fresh receipt upon re-confirmation.
Confirmation depth is a local policy decision and is not encoded here.

## Output
`MSEResult{passed, checks{}, errors[{code, check, detail}]}` — UIs must
surface the code, not a bare success/failure, and must map failures to the
lifecycle states `REJECTED` (pre-broadcast) / `UNKNOWN` (post-broadcast,
unverifiable) / `CONFLICTED` (competing spend observed). See
`state-machine.md`.
