package main

// The ten lifecycle states of specification/state-machine.md.
const (
	StateDiscovered = "DISCOVERED"
	StatePrepared   = "PREPARED"
	StateAuthorized = "AUTHORIZED"
	StateBroadcast  = "BROADCAST"
	StateConfirmed  = "CONFIRMED"
	StateVerified   = "VERIFIED"
	StateReconciled = "RECONCILED"
	StateRejected   = "REJECTED"
	StateUnknown    = "UNKNOWN"
	StateConflicted = "CONFLICTED"
)

// transitions is the exact normative state transition table. REJECTED and
// CONFLICTED are terminal; RECONCILED is not (reorg events withdraw completion).
var transitions = map[string]map[string]string{
	StateDiscovered: {
		"prepare":           StatePrepared,
		"invalid_signature": StateRejected,
	},
	StatePrepared: {
		"authorize_ok":      StateAuthorized,
		"invalid_signature": StateRejected,
	},
	StateAuthorized: {
		"broadcast":           StateBroadcast,
		"invalid_signature":   StateRejected,
		"unconfirmed_timeout": StateUnknown,
	},
	StateBroadcast: {
		"confirmed":           StateConfirmed,
		"competing_spend":     StateConflicted,
		"unconfirmed_timeout": StateUnknown,
	},
	StateConfirmed: {
		"verify_ok":                 StateVerified,
		"competing_spend":           StateConflicted,
		"verify_failed_unknown":     StateUnknown,
		"reorg_orphaned":            StateUnknown,
		"reorg_competing_confirmed": StateConflicted,
		"reorg_replaced_with_tx":    StateUnknown,
	},
	StateVerified: {
		"reconcile_ok":              StateReconciled,
		"reconcile_mismatch":        StateUnknown,
		"reorg_orphaned":            StateUnknown,
		"reorg_competing_confirmed": StateConflicted,
		"reorg_replaced_with_tx":    StateUnknown,
	},
	StateUnknown: {
		"confirmed":       StateConfirmed,
		"still_unknown":   StateUnknown,
		"competing_spend": StateConflicted,
	},
	StateReconciled: {
		"reorg_orphaned":            StateUnknown,
		"reorg_competing_confirmed": StateConflicted,
		"reorg_replaced_with_tx":    StateUnknown,
	},
	StateRejected:   {},
	StateConflicted: {},
}

// Fire applies event to state. It returns the next state and true if the
// transition is defined; otherwise it returns ("", false) (fail closed).
func Fire(state, event string) (string, bool) {
	row, ok := transitions[state]
	if !ok {
		return "", false
	}
	next, ok := row[event]
	if !ok {
		return "", false
	}
	return next, true
}

// RunLifecycle replays an event sequence from DISCOVERED, recording history
// entries in the same format as the conformance vectors. On an illegal event
// it reports the offending event and returns false.
func RunLifecycle(events []string) (final string, history []string, illegalEvent string, ok bool) {
	state := StateDiscovered
	history = append(history, state)
	for _, ev := range events {
		next, valid := Fire(state, ev)
		if !valid {
			return state, history, ev, false
		}
		state = next
		history = append(history, ev+" -> "+next)
	}
	return state, history, "", true
}
