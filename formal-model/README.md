# Formal model — lifecycle invariants

`model_check.py` exhaustively explores (BFS, depth ≤12) every path through
the `specification/state-machine.md` transition table imported from the
reference implementation (`prototype/qmigrate/mse.py: TRANSITIONS`), so the
checked model and the tested code cannot silently diverge.

Invariants:
- **I1/I2** `RECONCILED` only via `VERIFIED` only via `CONFIRMED`.
- **I3** No confirmation-skipping path (`BROADCAST ≠ CONFIRMED`).
- **I4** `UNKNOWN` reachable from broadcast timeouts and non-terminal.
- **I5** `REJECTED`/`CONFLICTED`/`RECONCILED` terminal.
- **I6** All 10 states reachable.

Current result (v0.2): 1,854 paths explored, 10/10 states reachable,
104 paths end in `RECONCILED` (shortest: prepare → authorize_ok →
broadcast → confirmed → verify_ok → reconcile_ok), **all invariants hold**.

Scope honesty: this checks the *lifecycle logic*, not cryptography or
consensus. TLA+/Alloy models of signer-state and PSBT flows are roadmap
items (`paper §9`), not claimed here.
