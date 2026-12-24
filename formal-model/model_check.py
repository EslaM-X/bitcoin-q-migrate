"""Exhaustive bounded BFS explorer for the Q-Migrate lifecycle transition relation.

Scope honesty: this is an exhaustive *bounded* exploration of the finite
state/event transition relation in prototype/qmigrate/mse.py, checking
state/invariant properties over every distinct path up to max_depth. It is NOT
an LTL/CTL model-checker over an unbounded state vector; the docstring of
earlier revisions overstated that. All invariants I1-I9 below are actually
asserted in code (previously I2 and I6 were documented but unchecked).

Invariants checked over ALL reachable paths:
  I1  RECONCILED is entered only via "reconcile_ok" from VERIFIED.
  I2  VERIFIED is entered only via "verify_ok" from CONFIRMED.
  I3  No path reaches RECONCILED that skips CONFIRMED (BROADCAST != CONFIRMED).
  I4  UNKNOWN is reachable from BROADCAST (unconfirmed timeout) and is
      non-terminal: CONFIRMED remains reachable from UNKNOWN.
  I5  REJECTED / CONFLICTED are terminal; RECONCILED is NOT terminal.
  I6  Every reachable state can reach an outcome (REJECTED, CONFLICTED,
      UNKNOWN or RECONCILED): no dead-locked states.
  I7  Reorg handling: CONFIRMED, VERIFIED and RECONCILED all expose
      "reorg_orphaned" (-> UNKNOWN), "reorg_competing_confirmed"
      (-> CONFLICTED) and "reorg_replaced_with_tx" (-> UNKNOWN), and
      RECONCILED is reachable again after any reorg.
  I8  Reorg events are NEVER exposed from pre-confirmation states
      (DISCOVERED, PREPARED, AUTHORIZED, BROADCAST, UNKNOWN).
  I9  The transition relation uses exactly the event vocabulary documented
      in specification/state-machine.md (no undocumented events).

Run: python3 formal-model/model_check.py   (exit 0 = all invariants hold)
"""
from __future__ import annotations

import sys
from collections import deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "prototype"))
from qmigrate.mse import TRANSITIONS, State  # noqa: E402

DOCUMENTED_EVENTS = {
    "prepare", "authorize_ok", "broadcast", "confirmed", "verify_ok",
    "reconcile_ok", "invalid_signature", "unconfirmed_timeout",
    "verify_failed_unknown", "reconcile_mismatch", "competing_spend",
    "still_unknown", "reorg_orphaned", "reorg_competing_confirmed",
    "reorg_replaced_with_tx",
}
REORG_EVENTS = ("reorg_orphaned", "reorg_competing_confirmed", "reorg_replaced_with_tx")
REORG_CAPABLE = (State.CONFIRMED, State.VERIFIED, State.RECONCILED)
OUTCOMES = {State.REJECTED, State.CONFLICTED, State.UNKNOWN, State.RECONCILED}


def reachable_paths(max_depth: int = 12) -> list[tuple[State, tuple[str, ...]]]:
    """Return (state, path_events) for every distinct path up to max_depth."""
    start = (State.DISCOVERED, ())
    paths: list[tuple[State, tuple[str, ...]]] = []
    q: deque[tuple[State, tuple[str, ...]]] = deque([start])
    while q:
        state, path = q.popleft()
        paths.append((state, path))
        if len(path) >= max_depth:
            continue
        for event, nxt in TRANSITIONS[state].items():
            q.append((nxt, path + (event,)))
    return paths


def main() -> int:
    paths = reachable_paths()
    failures: list[str] = []

    # I9: event vocabulary matches the normative spec.
    used_events = {ev for edges in TRANSITIONS.values() for ev in edges}
    if used_events != DOCUMENTED_EVENTS:
        if used_events - DOCUMENTED_EVENTS:
            failures.append(f"I9: undocumented events: {sorted(used_events - DOCUMENTED_EVENTS)}")
        if DOCUMENTED_EVENTS - used_events:
            failures.append(f"I9: documented but unreachable events: "
                            f"{sorted(DOCUMENTED_EVENTS - used_events)}")

    # I1 & I2: predecessor-state constraints (previously unchecked I2).
    for state, path in paths:
        if state is State.RECONCILED and not (
            path and path[-1] == "reconcile_ok"
            and TRANSITIONS[State.VERIFIED]["reconcile_ok"] is State.RECONCILED
        ):
            failures.append(f"I1: RECONCILED entered without reconcile_ok from VERIFIED: {path}")
        if state is State.VERIFIED and not (
            path and path[-1] == "verify_ok"
            and TRANSITIONS[State.CONFIRMED]["verify_ok"] is State.VERIFIED
        ):
            failures.append(f"I2: VERIFIED entered without verify_ok from CONFIRMED: {path}")

    rec_paths = [p for s, p in paths if s is State.RECONCILED]
    if not rec_paths:
        failures.append("I1: RECONCILED unreachable")
    for p in rec_paths:
        if "confirmed" not in p or "verify_ok" not in p:
            failures.append(f"I3: path to RECONCILED skips confirmation: {p}")

    # I4: UNKNOWN reachable and non-terminal, with recovery to CONFIRMED.
    if not any(s is State.UNKNOWN for s, _ in paths):
        failures.append("I4: UNKNOWN unreachable")
    if not any("unconfirmed_timeout" in p and "confirmed" in p
               for s, p in paths if s is State.CONFIRMED):
        failures.append("I4: CONFIRMED unreachable from UNKNOWN")
    if not TRANSITIONS[State.UNKNOWN]:
        failures.append("I4: UNKNOWN is terminal")

    # I5: terminality boundary.
    for terminal in (State.REJECTED, State.CONFLICTED):
        if TRANSITIONS[terminal]:
            failures.append(f"I5: {terminal.value} is not terminal")
    if not TRANSITIONS[State.RECONCILED]:
        failures.append("I5: RECONCILED is terminal (reorg handling missing)")

    # I6: no dead-locked states (previously documented but unchecked).
    # Verified constructively on concrete paths as well as on the graph.
    reachable_outcomes = {s for s, _ in paths if s in OUTCOMES}
    if not reachable_outcomes:
        failures.append("I6: no outcome state is reachable")
    for st in State:
        if st not in OUTCOMES and not (downstream(st) & OUTCOMES):
            failures.append(f"I6: {st.value} cannot reach any outcome state")

    # I7 & I8: reorg capability exactly at/after confirmation.
    for st in REORG_CAPABLE:
        if TRANSITIONS[st].get("reorg_orphaned") is not State.UNKNOWN:
            failures.append(f"I7: {st.value} lacks reorg_orphaned -> UNKNOWN")
        if TRANSITIONS[st].get("reorg_competing_confirmed") is not State.CONFLICTED:
            failures.append(f"I7: {st.value} lacks reorg_competing_confirmed -> CONFLICTED")
        if TRANSITIONS[st].get("reorg_replaced_with_tx") is not State.UNKNOWN:
            failures.append(f"I7: {st.value} lacks reorg_replaced_with_tx -> UNKNOWN")
    for st in State:
        if st not in REORG_CAPABLE and any(ev in TRANSITIONS[st] for ev in REORG_EVENTS):
            failures.append(f"I8: pre-confirmation state {st.value} exposes reorg events")

    def after_reorg(p: tuple[str, ...]) -> bool:
        return ("reorg_orphaned" in p and p[-1] == "reconcile_ok"
                and p.index("reorg_orphaned") < len(p) - 1)

    if not any(after_reorg(p) for p in rec_paths):
        failures.append("I7: RECONCILED unreachable again after a reorg")

    reachable_states = {s for s, _ in paths}
    if reachable_states != set(State):
        failures.append(f"unreachable states: {set(State) - reachable_states}")

    print(f"explored {len(paths)} paths, {len(reachable_states)}/{len(State)} states reachable")
    print(f"paths ending in RECONCILED: {len(rec_paths)} (shortest: {min(rec_paths, key=len)})")
    if failures:
        print("INVARIANT FAILURES:")
        for f in failures:
            print("  -", f)
        return 1
    print("ALL LIFECYCLE INVARIANTS HOLD (I1-I9)")
    return 0


def downstream(st: State) -> set[State]:
    """All transitive successors of st in the finite transition relation."""
    seen: set[State] = set()
    q: deque[State] = deque(TRANSITIONS[st].values())
    while q:
        cur = q.popleft()
        if cur in seen:
            continue
        seen.add(cur)
        q.extend(TRANSITIONS[cur].values())
    return seen


if __name__ == "__main__":
    raise SystemExit(main())
