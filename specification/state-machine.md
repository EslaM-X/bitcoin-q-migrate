# Q-Migrate lifecycle state machine (normative)

```
DISCOVERED ──prepare──▶ PREPARED ──authorize_ok──▶ AUTHORIZED ──broadcast──▶ BROADCAST
    │                      │                          │                       │   │
    │invalid_signature     │invalid_signature         │unconfirmed_timeout    │   │
    ▼                      ▼                          ▼                       ▼   ▼
 REJECTED               REJECTED                    UNKNOWN              CONFIRMED CONFLICTED
                                                                      │           (competing_spend)
                                              UNKNOWN ──confirmed──▶  │
                                                                      ▼
                                            verify_ok ───────────▶ VERIFIED ──reconcile_ok──▶ RECONCILED
```

| State | Meaning | Wallet MUST NOT |
|---|---|---|
| `DISCOVERED` | Source UTXO identified; exposure class recorded | Broadcast anything |
| `PREPARED` | Destination + policy + intent committed (MSE checks 2,3,5,7,8,9 pre-checked) | Sign before destination shown to owner |
| `AUTHORIZED` | MSE-1 fully passing; signatures valid (checks 1,4,6) | Alter destination/fee/policy without re-running MSE-1 |
| `BROADCAST` | Tx sent to network | Claim success; delete old keys; rotate backups; reuse signer state |
| `CONFIRMED` | Included in a block | Claim the *new* wallet is safe (destination possession unproven) |
| `VERIFIED` | Independent re-check: MSE-1 on-chain incl. genesis binding; destination key possession demonstrated locally | Skip reconciliation |
| `RECONCILED` | Expected vs actual UTXO set match. **Not terminal:** a reorg can withdraw completion (see below). Old-key retirement is a separate explicit recovery-policy decision, never implied by this state | Discard the last source-key recovery path (on `RECONCILED` alone) |
| `REJECTED` | Invalid signature / destination mismatch / policy violation (terminal) | Retry silently with altered intent |
| `UNKNOWN` | Outcome unobservable (timeout, verify failure, reconcile mismatch) | Assume failure *or* success; may re-observe → `CONFIRMED`/`CONFLICTED` |
| `CONFLICTED` | Competing spend of source observed (terminal) | — |

Events: `prepare`, `authorize_ok`, `broadcast`, `confirmed`, `verify_ok`,
`reconcile_ok`, `invalid_signature`, `unconfirmed_timeout`,
`verify_failed_unknown`, `reconcile_mismatch`, `competing_spend`, `still_unknown`,
`reorg_orphaned`, `reorg_competing_confirmed`, `reorg_replaced_with_tx`.

Reorg handling (added after mailing-list feedback, Dec 2026): from
`CONFIRMED`, `VERIFIED`, and `RECONCILED`, `reorg_orphaned` (the observed
confirming block is no longer on the active chain and contains neither the
migration nor a competing spend) transitions to `UNKNOWN`;
`reorg_competing_confirmed` transitions to `CONFLICTED`;
`reorg_replaced_with_tx` (the replacement block at the same height **does**
contain the migration, but the old receipt is stale because field 0x0B
changed) transitions to `UNKNOWN` for fresh verification. The orphaned
receipt is retained for audit; completion is withdrawn. If the transaction
confirms again (including in a replacement block), the wallet re-runs
verification and reconciliation and issues a **fresh** receipt bound to the
new confirming block hash (QMR field 0x0B). Confirmation-depth requirements
remain a local wallet policy decision.

Invariants (exhaustively checked over all 26,322 distinct bounded paths in
`formal-model/model_check.py`, I1–I9; note the checker is a bounded BFS
explorer of this finite transition relation, not an unbounded LTL prover):
1. `RECONCILED` entered only via `reconcile_ok` from `VERIFIED`;
   `VERIFIED` entered only via `verify_ok` from `CONFIRMED` (I1, I2).
2. No path skips confirmation: `BROADCAST ≠ CONFIRMED ≠ VERIFIED ≠ RECONCILED` (I3).
3. `UNKNOWN` is non-terminal and reachable wherever observation can fail (I4).
4. `REJECTED` and `CONFLICTED` are terminal. `RECONCILED` is **not**
   terminal: it can exit via reorg events and be reached again afterwards (I5).
5. Every reachable state can reach an outcome state; no dead-locked states (I6).
6. Reorg events exist exactly on `CONFIRMED`, `VERIFIED` and `RECONCILED`
   (I7, I8), and every event in the transition table belongs to the documented
   vocabulary above (I9).

Fee-bumping/RBF of the migration tx itself is a *new* `AUTHORIZED` intent
(same destination commitment; amount/fee may change only within MSE check 8),
never an in-place edit of a broadcast intent.
