//! Language-neutral MSE-1 predicate (checks 1..9) over conformance inputs.

use std::collections::BTreeMap;

use crate::json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    ClassicalOnly,
    HybridAnd,
    PqOnly,
}

impl Policy {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "CLASSICAL_ONLY" => Some(Self::ClassicalOnly),
            "HYBRID_AND" => Some(Self::HybridAnd),
            "PQ_ONLY" => Some(Self::PqOnly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClassicalOnly => "CLASSICAL_ONLY",
            Self::HybridAnd => "HYBRID_AND",
            Self::PqOnly => "PQ_ONLY",
        }
    }

    /// Monotonic transitions allowed by the MSE-1 section 4 lattice.
    pub fn allows_monotonic(self, dst: Self) -> bool {
        matches!(
            (self, dst),
            (Self::ClassicalOnly, _)
                | (Self::HybridAnd, Self::HybridAnd)
                | (Self::PqOnly, Self::PqOnly)
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AlgorithmInfo {
    pub min_version: u16,
    pub stateful: bool,
}

/// Fail-closed algorithm registry (MSE-1 section 5).
pub fn registry() -> &'static [(&'static str, AlgorithmInfo)] {
    &[
        (
            "SLH-DSA-128s",
            AlgorithmInfo {
                min_version: 1,
                stateful: false,
            },
        ),
        (
            "SLH-DSA-128f",
            AlgorithmInfo {
                min_version: 1,
                stateful: false,
            },
        ),
        (
            "ML-DSA-65",
            AlgorithmInfo {
                min_version: 1,
                stateful: false,
            },
        ),
        (
            "SHRINCS",
            AlgorithmInfo {
                min_version: 1,
                stateful: true,
            },
        ),
        (
            "SHRIMPS",
            AlgorithmInfo {
                min_version: 1,
                stateful: true,
            },
        ),
    ]
}

pub fn lookup_algorithm(id: &str) -> Option<AlgorithmInfo> {
    registry()
        .iter()
        .find(|(name, _)| *name == id)
        .map(|(_, info)| *info)
}

#[derive(Debug, Clone)]
pub struct StatefulSigner {
    pub counter: i64,
    pub last_seen_counter: i64,
    pub budget: i64,
    pub device_restored: bool,
    pub path: String,
    pub reserved_before_release: bool,
    pub sibling_restored: bool,
}

#[derive(Debug, Clone)]
pub struct MseInput {
    pub classical_valid: bool,
    pub pq_valid: bool,
    pub signed_destination_matches: bool,
    pub source_policy: Policy,
    pub destination_policy: Policy,
    pub explicit_policy_change: bool,
    pub policy_change_threat_model: String,
    pub algo_id: String,
    pub algo_version: u16,
    pub stateful_signer: Option<StatefulSigner>,
    pub intent_replayed: bool,
    pub current_height: u64,
    pub expires_at_height: u64,
    pub genesis_hash: String,
    pub audited_genesis_hash: String,
    pub source_amount_sats: u64,
    pub destination_amount_sats: u64,
    pub fee_sats: u64,
    pub forbidden_evidence_keys: Vec<String>,
    pub intent_id: String,
}

impl MseInput {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let source_policy = Policy::parse(v.req_str("source_policy")?)
            .ok_or_else(|| "unknown source_policy".to_string())?;
        let destination_policy = Policy::parse(v.req_str("destination_policy")?)
            .ok_or_else(|| "unknown destination_policy".to_string())?;

        let stateful_signer = match v.get("stateful_signer") {
            None | Some(Value::Null) => None,
            Some(st) => Some(StatefulSigner {
                counter: st.req_i64("counter")?,
                last_seen_counter: st.req_i64("last_seen_counter")?,
                budget: st.req_i64("budget")?,
                device_restored: st.req_bool("device_restored")?,
                path: st.req_str("path")?.to_string(),
                reserved_before_release: st.req_bool("reserved_before_release")?,
                sibling_restored: st.req_bool("sibling_restored")?,
            }),
        };

        let keys = v
            .req_array("forbidden_evidence_keys")?
            .iter()
            .map(|k| {
                k.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| "non-string forbidden evidence key".to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            classical_valid: v.req_bool("classical_valid")?,
            pq_valid: v.req_bool("pq_valid")?,
            signed_destination_matches: v.req_bool("signed_destination_matches")?,
            source_policy,
            destination_policy,
            explicit_policy_change: v.req_bool("explicit_policy_change")?,
            policy_change_threat_model: v.req_str("policy_change_threat_model")?.to_string(),
            algo_id: v.req_str("algo_id")?.to_string(),
            algo_version: v.req_u64("algo_version")? as u16,
            stateful_signer,
            intent_replayed: v.req_bool("intent_replayed")?,
            current_height: v.req_u64("current_height")?,
            expires_at_height: v.req_u64("expires_at_height")?,
            genesis_hash: v.req_str("genesis_hash")?.to_string(),
            audited_genesis_hash: v.req_str("audited_genesis_hash")?.to_string(),
            source_amount_sats: v.req_u64("source_amount_sats")?,
            destination_amount_sats: v.req_u64("destination_amount_sats")?,
            fee_sats: v.req_u64("fee_sats")?,
            forbidden_evidence_keys: keys,
            intent_id: v.req_str("intent_id")?.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MseResult {
    pub passed: bool,
    pub checks: BTreeMap<String, bool>,
    pub error_codes: Vec<String>,
}

/// Evaluate the MSE-1 envelope in check order 1..9, reproducing the reference
/// short-circuit chain-binding audit (`evaluate_on_chain`).
pub fn evaluate(input: &MseInput) -> MseResult {
    // On-chain genesis mismatch short-circuits all other checks (RPL-03 alone).
    if input.audited_genesis_hash != input.genesis_hash {
        let mut checks = BTreeMap::new();
        checks.insert("chain_binding".into(), false);
        return MseResult {
            passed: false,
            checks,
            error_codes: vec!["MSE-ERR-RPL-03".into()],
        };
    }

    let mut checks = BTreeMap::new();
    let mut errors: Vec<String> = Vec::new();
    let fail =
        |check: &str, code: &str, checks: &mut BTreeMap<String, bool>, errors: &mut Vec<String>| {
            checks.insert(check.to_string(), false);
            errors.push(code.to_string());
        };

    // Check 1: ownership authorisation.
    let ownership = input.classical_valid;
    checks.insert("ownership".into(), ownership);
    if !ownership {
        fail("ownership", "MSE-ERR-OWN-01", &mut checks, &mut errors);
    }

    // Check 2: destination binding.
    let binding = input.signed_destination_matches;
    checks.insert("binding".into(), binding);
    if !binding {
        fail("binding", "MSE-ERR-BIND-01", &mut checks, &mut errors);
    }

    // Check 3: policy monotonicity and explicit HYBRID_AND -> PQ_ONLY change.
    let mono_ok = input
        .source_policy
        .allows_monotonic(input.destination_policy);
    let explicit_case =
        input.source_policy == Policy::HybridAnd && input.destination_policy == Policy::PqOnly;
    let explicit_ok =
        input.explicit_policy_change && !input.policy_change_threat_model.trim().is_empty();
    checks.insert(
        "explicit_policy_change".into(),
        if explicit_case { explicit_ok } else { true },
    );
    checks.insert(
        "policy_monotonicity".into(),
        mono_ok || (explicit_case && explicit_ok),
    );
    if explicit_case && !explicit_ok {
        fail(
            "policy_monotonicity",
            "MSE-ERR-POL-03",
            &mut checks,
            &mut errors,
        );
    } else if !mono_ok {
        fail(
            "policy_monotonicity",
            "MSE-ERR-POL-01",
            &mut checks,
            &mut errors,
        );
    }

    // Check 4: hybrid / PQ completeness.
    let hybrid_completeness = match input.destination_policy {
        Policy::ClassicalOnly => true,
        Policy::HybridAnd => input.classical_valid && input.pq_valid,
        // The migration spend may be classical-signed for PQ_ONLY destinations.
        Policy::PqOnly => input.pq_valid || input.classical_valid,
    };
    checks.insert("hybrid_completeness".into(), hybrid_completeness);
    if !hybrid_completeness {
        fail(
            "hybrid_completeness",
            "MSE-ERR-POL-02",
            &mut checks,
            &mut errors,
        );
    }

    // Check 5: fail-closed PQ algorithm registry.
    let algo = lookup_algorithm(&input.algo_id);
    let mut pq_ok = true;
    if input.destination_policy != Policy::ClassicalOnly {
        match algo {
            None => {
                pq_ok = false;
                fail("pq_algorithm", "MSE-ERR-ALG-01", &mut checks, &mut errors);
            }
            Some(info) if input.algo_version < info.min_version => {
                pq_ok = false;
                fail("pq_algorithm", "MSE-ERR-ALG-02", &mut checks, &mut errors);
            }
            _ => {}
        }
    }
    checks.insert("pq_algorithm".into(), pq_ok);

    // Check 6: stateful-signer interlock.
    let mut sf_ok = true;
    if algo.is_some_and(|info| info.stateful) {
        if let Some(st) = &input.stateful_signer {
            let code = if st.counter <= st.last_seen_counter {
                Some("MSE-ERR-STF-01")
            } else if st.counter >= st.budget {
                Some("MSE-ERR-STF-02")
            } else if st.device_restored && st.path == "compact" {
                Some("MSE-ERR-STF-03")
            } else if st.path == "compact" && !st.reserved_before_release {
                Some("MSE-ERR-STF-04")
            } else if st.path == "compact" && st.sibling_restored {
                Some("MSE-ERR-STF-05")
            } else {
                None
            };
            if let Some(code) = code {
                sf_ok = false;
                fail("stateful_signer", code, &mut checks, &mut errors);
            }
        }
    }
    checks.insert("stateful_signer".into(), sf_ok);

    // Check 7: replay / context (chain binding handled above).
    let mut replay_ok = true;
    if input.intent_replayed {
        replay_ok = false;
        fail("replay_context", "MSE-ERR-RPL-01", &mut checks, &mut errors);
    } else if input.current_height > input.expires_at_height {
        replay_ok = false;
        fail("replay_context", "MSE-ERR-RPL-02", &mut checks, &mut errors);
    }
    checks.insert("replay_context".into(), replay_ok);

    // Check 8: amounts.
    let amounts = input.destination_amount_sats > 0
        && (input.destination_amount_sats as u128 + input.fee_sats as u128)
            <= input.source_amount_sats as u128;
    checks.insert("amounts".into(), amounts);
    if !amounts {
        fail("amounts", "MSE-ERR-AMT-01", &mut checks, &mut errors);
    }

    // Check 9: no secret leakage into evidence/receipt material (fail closed).
    let leak_ok = input.forbidden_evidence_keys.is_empty();
    checks.insert("no_secret_leakage".into(), leak_ok);
    if !leak_ok {
        fail(
            "no_secret_leakage",
            "MSE-ERR-LEAK-01",
            &mut checks,
            &mut errors,
        );
    }

    MseResult {
        passed: errors.is_empty(),
        checks,
        error_codes: errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_and_lattice() {
        assert_eq!(registry().len(), 5);
        assert!(lookup_algorithm("SLH-DSA-128s").is_some());
        assert!(lookup_algorithm("SHRINCS").unwrap().stateful);
        assert!(lookup_algorithm("UNKNOWN-PQ-999").is_none());
        assert!(Policy::ClassicalOnly.allows_monotonic(Policy::PqOnly));
        assert!(!Policy::HybridAnd.allows_monotonic(Policy::PqOnly));
        assert!(!Policy::PqOnly.allows_monotonic(Policy::HybridAnd));
    }
}
