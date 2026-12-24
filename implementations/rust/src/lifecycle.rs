//! Q-Migrate lifecycle state machine (specification/state-machine.md).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Discovered,
    Prepared,
    Authorized,
    Broadcast,
    Confirmed,
    Verified,
    Reconciled,
    Rejected,
    Unknown,
    Conflicted,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovered => "DISCOVERED",
            Self::Prepared => "PREPARED",
            Self::Authorized => "AUTHORIZED",
            Self::Broadcast => "BROADCAST",
            Self::Confirmed => "CONFIRMED",
            Self::Verified => "VERIFIED",
            Self::Reconciled => "RECONCILED",
            Self::Rejected => "REJECTED",
            Self::Unknown => "UNKNOWN",
            Self::Conflicted => "CONFLICTED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "DISCOVERED" => Some(Self::Discovered),
            "PREPARED" => Some(Self::Prepared),
            "AUTHORIZED" => Some(Self::Authorized),
            "BROADCAST" => Some(Self::Broadcast),
            "CONFIRMED" => Some(Self::Confirmed),
            "VERIFIED" => Some(Self::Verified),
            "RECONCILED" => Some(Self::Reconciled),
            "REJECTED" => Some(Self::Rejected),
            "UNKNOWN" => Some(Self::Unknown),
            "CONFLICTED" => Some(Self::Conflicted),
            _ => None,
        }
    }

    pub fn fire(self, event: &str) -> Result<Self, ()> {
        fire(self, event)
    }
}

/// Exact transition table from `prototype/qmigrate/mse.py::TRANSITIONS`.
pub fn fire(state: State, event: &str) -> Result<State, ()> {
    let next = match (state, event) {
        (State::Discovered, "prepare") => State::Prepared,
        (State::Discovered, "invalid_signature") => State::Rejected,
        (State::Prepared, "authorize_ok") => State::Authorized,
        (State::Prepared, "invalid_signature") => State::Rejected,
        (State::Authorized, "broadcast") => State::Broadcast,
        (State::Authorized, "invalid_signature") => State::Rejected,
        (State::Authorized, "unconfirmed_timeout") => State::Unknown,
        (State::Broadcast, "confirmed") => State::Confirmed,
        (State::Broadcast, "competing_spend") => State::Conflicted,
        (State::Broadcast, "unconfirmed_timeout") => State::Unknown,
        (State::Confirmed, "verify_ok") => State::Verified,
        (State::Confirmed, "competing_spend") => State::Conflicted,
        (State::Confirmed, "verify_failed_unknown") => State::Unknown,
        (State::Confirmed, "reorg_orphaned") => State::Unknown,
        (State::Confirmed, "reorg_competing_confirmed") => State::Conflicted,
        (State::Confirmed, "reorg_replaced_with_tx") => State::Unknown,
        (State::Verified, "reconcile_ok") => State::Reconciled,
        (State::Verified, "reconcile_mismatch") => State::Unknown,
        (State::Verified, "reorg_orphaned") => State::Unknown,
        (State::Verified, "reorg_competing_confirmed") => State::Conflicted,
        (State::Verified, "reorg_replaced_with_tx") => State::Unknown,
        (State::Unknown, "confirmed") => State::Confirmed,
        (State::Unknown, "still_unknown") => State::Unknown,
        (State::Unknown, "competing_spend") => State::Conflicted,
        // RECONCILED is NOT terminal: reorg events withdraw completion.
        (State::Reconciled, "reorg_orphaned") => State::Unknown,
        (State::Reconciled, "reorg_competing_confirmed") => State::Conflicted,
        (State::Reconciled, "reorg_replaced_with_tx") => State::Unknown,
        // REJECTED and CONFLICTED are terminal.
        _ => return Err(()),
    };
    Ok(next)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    pub state: State,
    pub history: Vec<String>,
    pub illegal: bool,
}

/// Replay an event sequence from `DISCOVERED`, recording history like the reference.
pub fn run(events: &[String]) -> RunResult {
    let mut state = State::Discovered;
    let mut history = vec![State::Discovered.as_str().to_string()];
    for event in events {
        match fire(state, event) {
            Ok(next) => {
                history.push(format!("{event} -> {}", next.as_str()));
                state = next;
            }
            Err(()) => {
                return RunResult {
                    state,
                    history,
                    illegal: true,
                };
            }
        }
    }
    RunResult {
        state,
        history,
        illegal: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_and_reorg() {
        let ev = |s: &str| s.to_string();
        let seq: Vec<String> = [
            "prepare",
            "authorize_ok",
            "broadcast",
            "confirmed",
            "verify_ok",
            "reconcile_ok",
            "reorg_orphaned",
        ]
        .iter()
        .map(|s| ev(s))
        .collect();
        let r = run(&seq);
        assert!(!r.illegal);
        assert_eq!(r.state, State::Unknown);
        assert_eq!(r.history.len(), 8);
    }

    #[test]
    fn terminal_and_illegal() {
        assert_eq!(fire(State::Rejected, "prepare"), Err(()));
        assert_eq!(fire(State::Conflicted, "confirmed"), Err(()));
        assert_eq!(fire(State::Broadcast, "verify_ok"), Err(()));
        assert_eq!(
            fire(State::Reconciled, "reorg_replaced_with_tx"),
            Ok(State::Unknown)
        );
    }
}
