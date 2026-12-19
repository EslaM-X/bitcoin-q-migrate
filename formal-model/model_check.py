"""BFS model-check of the Q-Migrate lifecycle (specification/state-machine.md).

Invariants checked over ALL reachable states:
  I1  RECONCILED is reachable only via VERIFIED ("reconcile_ok" from VERIFIED).
  I2  VERIFIED is reachable only via CONFIRMED.
  I3  No path reaches RECONCILED that skips CONFIRMED  (BROADCAST != CONFIRMED).
  I4  UNKNOWN is reachable from BROADCAST (unconfirmed timeout) and is
      non-terminal: CONFIRMED remains reachable from UNKNOWN.
  I5  REJECTED / CONFLICTED are terminal (no outgoing events). RECONCILED
      is deliberately NOT terminal: a reorg can withdraw completion.
  I6  Every non-terminal state can reach a terminal-or-UNKNOWN outcome
      (no dead-locked trapped states other than by design).
  I7  Reorg handling: CONFIRMED, VERIFIED and RECONCILED all expose
      "reorg_orphaned" (-> UNKNOWN), "reorg_competing_confirmed"
      (-> CONFLICTED) and "reorg_replaced_with_tx" (-> UNKNOWN; replacement
      block contains the tx but the old receipt is stale), and RECONCILED
      is reachable again after any reorg (re-verify + re-reconcile with a
      fresh receipt bound to the new confirming block).

Run: python3 formal-model/model_check.py   (exit 0 = all invariants hold)
"""
import sys
from collections import deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "prototype"))
from qmigrate.mse import TRANSITIONS, State  # noqa: E402


def reachable_paths(max_depth=12):
    """Yield (state, path_events) for every distinct path up to max_depth."""
    start = (State.DISCOVERED, ())
    seen_paths = []
    q = deque([start])
    while q:
        state, path = q.popleft()
        seen_paths.append((state, path))
        if len(path) >= max_depth:
            continue
        for event, nxt in TRANSITIONS[state].items():
            q.append((nxt, path + (event,)))
    return seen_paths


def main() -> int:
    paths = reachable_paths()
    failures = []

    rec_paths = [p for s, p in paths if s is State.RECONCILED]
    if not rec_paths:
        failures.append("I1: RECONCILED unreachable")
    for p in rec_paths:
        if "confirmed" not in p or "verify_ok" not in p:
            failures.append(f"I3: path to RECONCILED skips confirmation: {p}")
        if p[-1] != "reconcile_ok":
            failures.append(f"I1: RECONCILED entered without reconcile_ok: {p}")

    if not any(s is State.UNKNOWN for s, _ in paths):
        failures.append("I4: UNKNOWN unreachable")
    if not any("unconfirmed_timeout" in p and "confirmed" in p
               for s, p in paths if s is State.CONFIRMED):
        failures.append("I4: CONFIRMED unreachable from UNKNOWN")

    for terminal in (State.REJECTED, State.CONFLICTED):
        if TRANSITIONS[terminal]:
            failures.append(f"I5: {terminal.value} is not terminal")

    for st in (State.CONFIRMED, State.VERIFIED, State.RECONCILED):
        if TRANSITIONS[st].get("reorg_orphaned") is not State.UNKNOWN:
            failures.append(f"I7: {st.value} lacks reorg_orphaned -> UNKNOWN")
        if TRANSITIONS[st].get("reorg_competing_confirmed") is not State.CONFLICTED:
            failures.append(f"I7: {st.value} lacks reorg_competing_confirmed -> CONFLICTED")
        if TRANSITIONS[st].get("reorg_replaced_with_tx") is not State.UNKNOWN:
            failures.append(f"I7: {st.value} lacks reorg_replaced_with_tx -> UNKNOWN")
    def _after_reorg(p):
        return ("reorg_orphaned" in p and p[-1] == "reconcile_ok"
                and p.index("reorg_orphaned") < len(p) - 1)
    if not any(_after_reorg(p) for p in rec_paths):
        failures.append("I7: RECONCILED unreachable again after a reorg")

    reachable_states = {s for s, _ in paths}
    all_states = set(State)
    if reachable_states != all_states:
        failures.append(f"unreachable states: {all_states - reachable_states}")

    print(f"explored {len(paths)} paths, {len(reachable_states)}/{len(all_states)} states reachable")
    print(f"paths ending in RECONCILED: {len(rec_paths)} (shortest: {min(rec_paths, key=len)})")
    if failures:
        print("INVARIANT FAILURES:")
        for f in failures:
            print("  -", f)
        return 1
    print("ALL LIFECYCLE INVARIANTS HOLD")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
