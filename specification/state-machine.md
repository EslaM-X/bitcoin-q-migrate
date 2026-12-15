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
| `RECONCILED` | Expected vs actual UTXO set match; old-key retirement decision explicit | — (terminal success) |
| `REJECTED` | Invalid signature / destination mismatch / policy violation (terminal) | Retry silently with altered intent |
| `UNKNOWN` | Outcome unobservable (timeout, verify failure, reconcile mismatch) | Assume failure *or* success; may re-observe → `CONFIRMED`/`CONFLICTED` |
| `CONFLICTED` | Competing spend of source observed (terminal) | — |

Events: `prepare`, `authorize_ok`, `broadcast`, `confirmed`, `verify_ok`,
`reconcile_ok`, `invalid_signature`, `unconfirmed_timeout`,
`verify_failed_unknown`, `reconcile_mismatch`, `competing_spend`, `still_unknown`.

Invariants (machine-checked in `formal-model/model_check.py`):
1. `RECONCILED` reachable only via `VERIFIED`; `VERIFIED` only via `CONFIRMED`.
2. No path skips confirmation: `BROADCAST ≠ CONFIRMED ≠ VERIFIED ≠ RECONCILED`.
3. `UNKNOWN` is non-terminal and reachable wherever observation can fail.
4. `REJECTED`, `CONFLICTED`, `RECONCILED` are terminal.

Fee-bumping/RBF of the migration tx itself is a *new* `AUTHORIZED` intent
(same destination commitment; amount/fee may change only within MSE check 8),
never an in-place edit of a broadcast intent.
