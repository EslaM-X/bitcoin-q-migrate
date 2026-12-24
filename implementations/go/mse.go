package main

import (
	"math"
	"strings"
)

// Policies of MSE-1 section 4.
const (
	PolicyClassical = "CLASSICAL_ONLY"
	PolicyHybrid    = "HYBRID_AND"
	PolicyPQ        = "PQ_ONLY"
)

// allowedTransitions is the monotonicity lattice (downgrade detector).
// HYBRID_AND -> PQ_ONLY is deliberately absent: it requires an explicit
// policy change with a stated threat model (MSE-ERR-POL-03).
var allowedTransitions = map[string]map[string]bool{
	PolicyClassical: {PolicyClassical: true, PolicyHybrid: true, PolicyPQ: true},
	PolicyHybrid:    {PolicyHybrid: true},
	PolicyPQ:        {PolicyPQ: true},
}

type algoInfo struct {
	MinVersion int
	Stateful   bool
}

// Fail-closed algorithm registry (MSE-1 section 5). Listing an algorithm is
// eligibility for evaluation, not an endorsement for consensus use.
var algorithmRegistry = map[string]algoInfo{
	"SLH-DSA-128s": {MinVersion: 1, Stateful: false},
	"SLH-DSA-128f": {MinVersion: 1, Stateful: false},
	"ML-DSA-65":    {MinVersion: 1, Stateful: false},
	"SHRINCS":      {MinVersion: 1, Stateful: true},
	"SHRIMPS":      {MinVersion: 1, Stateful: true},
}

var forbiddenEvidenceKeys = map[string]bool{
	"seed":          true,
	"mnemonic":      true,
	"private_key":   true,
	"privkey":       true,
	"xpriv":         true,
	"seed_phrase":   true,
	"entropy":       true,
	"backup_phrase": true,
	"master_key":    true,
}

// StatefulSigner holds the per-signature attestation inputs of MSE-1 section 6.
type StatefulSigner struct {
	Counter               int64  `json:"counter"`
	LastSeenCounter       int64  `json:"last_seen_counter"`
	Budget                int64  `json:"budget"`
	DeviceRestored        bool   `json:"device_restored"`
	Path                  string `json:"path"`
	ReservedBeforeRelease bool   `json:"reserved_before_release"`
	SiblingRestored       bool   `json:"sibling_restored"`
}

// MSEInput is the language-neutral predicate input used by the conformance
// vectors: cryptographic and commitment checks are pre-evaluated booleans.
type MSEInput struct {
	AlgoID                   string          `json:"algo_id"`
	AlgoVersion              int             `json:"algo_version"`
	AuditedGenesisHash       string          `json:"audited_genesis_hash"`
	ClassicalValid           bool            `json:"classical_valid"`
	CurrentHeight            int64           `json:"current_height"`
	DestinationAmountSats    int64           `json:"destination_amount_sats"`
	DestinationPolicy        string          `json:"destination_policy"`
	ExpiresAtHeight          int64           `json:"expires_at_height"`
	ExplicitPolicyChange     bool            `json:"explicit_policy_change"`
	FeeSats                  int64           `json:"fee_sats"`
	ForbiddenEvidenceKeys    []string        `json:"forbidden_evidence_keys"`
	GenesisHash              string          `json:"genesis_hash"`
	IntentID                 string          `json:"intent_id"`
	IntentReplayed           bool            `json:"intent_replayed"`
	PolicyChangeThreatModel  string          `json:"policy_change_threat_model"`
	PQValid                  bool            `json:"pq_valid"`
	SignedDestinationMatches bool            `json:"signed_destination_matches"`
	SourceAmountSats         int64           `json:"source_amount_sats"`
	SourcePolicy             string          `json:"source_policy"`
	StatefulSigner           *StatefulSigner `json:"stateful_signer"`
}

// MSEError records one failed MSE-1 check.
type MSEError struct {
	Code   string
	Check  string
	Detail string
}

// MSEResult is the outcome of MSE-1 evaluation.
type MSEResult struct {
	Passed bool
	Checks map[string]bool
	Errors []MSEError
}

// ErrorCodes returns the error codes in check order 1..9.
func (r MSEResult) ErrorCodes() []string {
	out := make([]string, 0, len(r.Errors))
	for _, e := range r.Errors {
		out = append(out, e.Code)
	}
	return out
}

func newMSEInputChecks() map[string]bool {
	return map[string]bool{
		"ownership":              true,
		"binding":                true,
		"explicit_policy_change": true,
		"policy_monotonicity":    true,
		"hybrid_completeness":    true,
		"pq_algorithm":           true,
		"stateful_signer":        true,
		"replay_context":         true,
		"amounts":                true,
		"no_secret_leakage":      true,
	}
}

// EvaluateMSE evaluates MSE-1 checks 1..9 in order over pre-evaluated inputs.
// It is fail-closed: any unknown policy or algorithm produces an error.
func EvaluateMSE(in MSEInput) MSEResult {
	res := MSEResult{Passed: true, Checks: newMSEInputChecks()}
	fail := func(check, code, detail string) {
		res.Passed = false
		res.Checks[check] = false
		res.Errors = append(res.Errors, MSEError{Code: "MSE-ERR-" + code, Check: check, Detail: detail})
	}

	// 1. Ownership authorization over the source UTXO. With source
	// authorization already reduced to a boolean, this is classicalValid.
	ownOK := in.ClassicalValid
	res.Checks["ownership"] = ownOK
	if !ownOK {
		fail("ownership", "OWN-01", "no valid authorisation for the source UTXO")
	}

	// 2. Destination binding: signed destination equals intended commitment.
	res.Checks["binding"] = in.SignedDestinationMatches
	if !in.SignedDestinationMatches {
		fail("binding", "BIND-01", "signed destination differs from intended destination")
	}

	// 3. Policy monotonicity and explicit HYBRID_AND -> PQ_ONLY change.
	monoOK := allowedTransitions[in.SourcePolicy][in.DestinationPolicy]
	explicitCase := in.SourcePolicy == PolicyHybrid && in.DestinationPolicy == PolicyPQ
	explicitOK := in.ExplicitPolicyChange && strings.TrimSpace(in.PolicyChangeThreatModel) != ""
	res.Checks["explicit_policy_change"] = explicitOK || !explicitCase
	res.Checks["policy_monotonicity"] = monoOK || (explicitCase && explicitOK)
	if explicitCase && !explicitOK {
		fail("policy_monotonicity", "POL-03",
			"HYBRID_AND -> PQ_ONLY requires explicit owner action and a stated threat model")
	} else if !monoOK && !explicitCase {
		fail("policy_monotonicity", "POL-01",
			"forbidden policy downgrade "+in.SourcePolicy+" -> "+in.DestinationPolicy)
	}

	// 4. Hybrid policy completeness.
	hyOK := true
	switch in.DestinationPolicy {
	case PolicyHybrid:
		hyOK = in.ClassicalValid && in.PQValid
	case PolicyPQ:
		// The migration spend itself may be classical-signed, but a
		// substituted signed destination with no PQ authorisation fails.
		hyOK = in.PQValid || in.ClassicalValid
		if !in.PQValid && !in.SignedDestinationMatches {
			hyOK = false
		}
	}
	res.Checks["hybrid_completeness"] = hyOK
	if !hyOK {
		fail("hybrid_completeness", "POL-02",
			"HYBRID_AND requires both classical and PQ authorisation")
	}

	// 5. PQ algorithm registry (fail closed).
	algo, known := algorithmRegistry[in.AlgoID]
	pqOK := true
	if in.DestinationPolicy != PolicyClassical {
		if !known {
			pqOK = false
			fail("pq_algorithm", "ALG-01", "algorithm not in registry (fail closed)")
		} else if in.AlgoVersion < algo.MinVersion {
			pqOK = false
			fail("pq_algorithm", "ALG-02", "algorithm version below minimum")
		}
	}
	res.Checks["pq_algorithm"] = pqOK

	// 6. Stateful-signer interlock (only for stateful algorithms with an attestation).
	sfOK := true
	if known && algo.Stateful && in.StatefulSigner != nil {
		st := in.StatefulSigner
		switch {
		case st.Counter <= st.LastSeenCounter:
			sfOK = false
			fail("stateful_signer", "STF-01", "signer counter rollback / reuse detected")
		case st.Counter >= st.Budget:
			sfOK = false
			fail("stateful_signer", "STF-02", "signing budget exhausted")
		case st.DeviceRestored && st.Path == "compact":
			sfOK = false
			fail("stateful_signer", "STF-03", "restored device must use the fallback path")
		case st.Path == "compact" && !st.ReservedBeforeRelease:
			sfOK = false
			fail("stateful_signer", "STF-04", "counter must be durably reserved before release")
		case st.Path == "compact" && st.SiblingRestored:
			sfOK = false
			fail("stateful_signer", "STF-05", "restored/cloned sibling precludes compact path")
		}
	}
	res.Checks["stateful_signer"] = sfOK

	// 7. Replay / context: single-use intent, unexpired.
	rpOK := true
	if in.IntentReplayed {
		rpOK = false
		fail("replay_context", "RPL-01", "intent ID already consumed (replay)")
	} else if in.CurrentHeight > in.ExpiresAtHeight {
		rpOK = false
		fail("replay_context", "RPL-02", "intent expired")
	}
	res.Checks["replay_context"] = rpOK

	// 8. Amounts: 0 < destination + fee <= source.
	amtOK := false
	if in.DestinationAmountSats > 0 {
		if in.FeeSats > 0 && in.DestinationAmountSats > math.MaxInt64-in.FeeSats {
			amtOK = false
		} else {
			amtOK = in.DestinationAmountSats+in.FeeSats <= in.SourceAmountSats
		}
	}
	res.Checks["amounts"] = amtOK
	if !amtOK {
		fail("amounts", "AMT-01", "destination amount + fee exceeds source amount (or non-positive)")
	}

	// 9. No secret leakage into evidence/receipt material (deny-list by key).
	leakOK := true
	for _, key := range in.ForbiddenEvidenceKeys {
		if forbiddenEvidenceKeys[key] {
			leakOK = false
			break
		}
	}
	res.Checks["no_secret_leakage"] = leakOK
	if !leakOK {
		fail("no_secret_leakage", "LEAK-01", "evidence contains a forbidden secret-bearing field")
	}

	return res
}

// EvaluateOnChain is the post-confirmation audit predicate. A genesis hash
// mismatch short-circuits with MSE-ERR-RPL-03 before checks 1..9 run.
func EvaluateOnChain(in MSEInput) MSEResult {
	if !strings.EqualFold(in.AuditedGenesisHash, in.GenesisHash) {
		return MSEResult{
			Passed: false,
			Checks: map[string]bool{"chain_binding": false},
			Errors: []MSEError{{Code: "MSE-ERR-RPL-03", Check: "chain_binding",
				Detail: "genesis hash mismatch (cross-network replay)"}},
		}
	}
	return EvaluateMSE(in)
}
