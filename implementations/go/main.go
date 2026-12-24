package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"
	"strings"
)

// Published v2 receipt hash from specification/qmr-format.md and vectors.json.
const PublishedQMRHash = "e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70"

// Mainnet genesis hash in RPC display order; QMR fields use internal order.
const MainnetGenesisDisplay = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

type validMigration struct {
	AlgoID                string          `json:"algo_id"`
	AlgoVersion           int             `json:"algo_version"`
	BlockHeight           uint32          `json:"block_height"`
	Checks                map[string]bool `json:"checks"`
	ConfirmingBlockHash   string          `json:"confirming_block_hash"`
	DestinationAmount     int64           `json:"destination_amount_sats"`
	DestinationCommit     string          `json:"destination_commitment"`
	Errors                []string        `json:"errors"`
	FeeSats               int64           `json:"fee_sats"`
	GenesisHash           string          `json:"genesis_hash"`
	GenesisHashRPCDisplay string          `json:"genesis_hash_rpc_display"`
	MSEPassed             bool            `json:"mse_passed"`
	Network               string          `json:"network"`
	Policy                string          `json:"policy"`
	QMRCanonicalEncodeHex string          `json:"qmr_canonical_encode_hex"`
	QMRHashHex            string          `json:"qmr_hash_hex"`
	QMRVersion            int             `json:"qmr_version"`
	SourceTxid            string          `json:"source_txid"`
	SourceVout            uint32          `json:"source_vout"`
	Txid                  string          `json:"txid"`
}

type vectorsFile struct {
	Description    string         `json:"description"`
	ValidMigration validMigration `json:"valid_migration"`
}

type expectedMSE struct {
	Checks     map[string]bool `json:"checks"`
	ErrorCodes []string        `json:"error_codes"`
	Passed     bool            `json:"passed"`
}

type mseCase struct {
	ID       string      `json:"id"`
	Input    MSEInput    `json:"input"`
	Expected expectedMSE `json:"expected"`
	Spec     string      `json:"spec"`
}

type qmrCase struct {
	ID                 string `json:"id"`
	CanonicalEncodeHex string `json:"canonical_encode_hex"`
	Domain             string `json:"domain"`
	ExpectVerify       bool   `json:"expect_verify"`
	ExpectedHashHex    string `json:"expected_hash_hex"`
	Spec               string `json:"spec"`
	VersionByte        *int   `json:"version_byte"`
}

type lifecycleCase struct {
	ID               string   `json:"id"`
	Events           []string `json:"events"`
	ExpectReconciled *bool    `json:"expect_reconciled"`
	ExpectedIllegal  *bool    `json:"expected_illegal"`
	ExpectedState    string   `json:"expected_state"`
	FinalHistory     []string `json:"final_history"`
}

type negativeFile struct {
	Description    string            `json:"description"`
	LifecycleCases []lifecycleCase   `json:"lifecycle_cases"`
	MSECases       []mseCase         `json:"mse_cases"`
	QMRCases       []qmrCase         `json:"qmr_cases"`
	Schema         map[string]string `json:"schema"`
}

func loadJSON(path string, target interface{}) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func internalFromDisplayHex(display string) (string, error) {
	raw, err := hex.DecodeString(display)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(reverseBytes(raw)), nil
}

// checkBasics verifies the published QMRHash and the genesis byte-order rule.
func checkBasics(v vectorsFile, report *[]string) bool {
	ok := true
	record := func(name string, good bool, detail string) {
		*report = append(*report, fmt.Sprintf("%s %s: %s", map[bool]string{true: "PASS", false: "FAIL"}[good], name, detail))
		if !good {
			ok = false
		}
	}

	internal, err := internalFromDisplayHex(MainnetGenesisDisplay)
	record("genesis-byte-order", err == nil && internal == v.ValidMigration.GenesisHash &&
		v.ValidMigration.GenesisHashRPCDisplay == MainnetGenesisDisplay,
		fmt.Sprintf("RPC display %s -> internal %s", MainnetGenesisDisplay, internal))

	raw, err := hex.DecodeString(v.ValidMigration.QMRCanonicalEncodeHex)
	hashOK := err == nil && QMRHash(raw) == PublishedQMRHash && v.ValidMigration.QMRHashHex == PublishedQMRHash
	record("published-qmr-hash", hashOK, PublishedQMRHash)

	var vbyte = v.ValidMigration.QMRVersion
	receiptOK := err == nil && VerifyReceipt(v.ValidMigration.QMRCanonicalEncodeHex, &vbyte, "", PublishedQMRHash)
	record("published-qmr-verify", receiptOK, "v2 domain + canonical decode")

	return ok
}

func checkMSECases(cases []mseCase, report *[]string) bool {
	ok := true
	for _, c := range cases {
		got := EvaluateOnChain(c.Input)
		good := got.Passed == c.Expected.Passed &&
			reflect.DeepEqual(got.ErrorCodes(), c.Expected.ErrorCodes) &&
			reflect.DeepEqual(got.Checks, c.Expected.Checks)
		*report = append(*report, fmt.Sprintf("%s MSE %s: errors=%v",
			map[bool]string{true: "PASS", false: "FAIL"}[good], c.ID, got.ErrorCodes()))
		if !good {
			ok = false
			*report = append(*report, fmt.Sprintf("     expected errors=%v passed=%v checks=%v; got passed=%v checks=%v",
				c.Expected.ErrorCodes, c.Expected.Passed, c.Expected.Checks, got.Passed, got.Checks))
		}
	}
	return ok
}

func checkQMRCases(cases []qmrCase, report *[]string) bool {
	ok := true
	for _, c := range cases {
		got := VerifyReceipt(c.CanonicalEncodeHex, c.VersionByte, c.Domain, c.ExpectedHashHex)
		good := got == c.ExpectVerify
		*report = append(*report, fmt.Sprintf("%s QMR %s: verify=%v (expected %v)",
			map[bool]string{true: "PASS", false: "FAIL"}[good], c.ID, got, c.ExpectVerify))
		if !good {
			ok = false
		}
	}
	return ok
}

func checkLifecycleCases(cases []lifecycleCase, report *[]string) bool {
	ok := true
	for _, c := range cases {
		state, history, illegal, valid := RunLifecycle(c.Events)
		good := true
		detail := fmt.Sprintf("state=%s", state)
		if c.ExpectedIllegal != nil && *c.ExpectedIllegal {
			good = !valid
			detail += fmt.Sprintf(" illegal_event=%s", illegal)
		} else {
			good = valid && state == c.ExpectedState &&
				reflect.DeepEqual(history, c.FinalHistory) &&
				c.ExpectReconciled != nil && ((state == StateReconciled) == *c.ExpectReconciled)
		}
		*report = append(*report, fmt.Sprintf("%s LC %s: %s",
			map[bool]string{true: "PASS", false: "FAIL"}[good], c.ID, detail))
		if !good {
			ok = false
			*report = append(*report, fmt.Sprintf("     expected state=%s history=%v illegal=%v; got state=%s history=%v valid=%v",
				c.ExpectedState, c.FinalHistory, c.ExpectedIllegal, state, history, valid))
		}
	}
	return ok
}

func runConformance(v vectorsFile, n negativeFile) ([]string, bool) {
	var report []string
	ok := true
	if !checkBasics(v, &report) {
		ok = false
	}
	if !checkMSECases(n.MSECases, &report) {
		ok = false
	}
	if !checkQMRCases(n.QMRCases, &report) {
		ok = false
	}
	if !checkLifecycleCases(n.LifecycleCases, &report) {
		ok = false
	}
	return report, ok
}

func main() {
	vectorsPath := flag.String("vectors", "../../test-vectors/vectors.json", "path to vectors.json")
	negativePath := flag.String("negative", "../../test-vectors/negative.json", "path to negative.json")
	flag.Parse()

	var v vectorsFile
	var n negativeFile
	if err := loadJSON(*vectorsPath, &v); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL load %s: %v\n", *vectorsPath, err)
		os.Exit(1)
	}
	if err := loadJSON(*negativePath, &n); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL load %s: %v\n", *negativePath, err)
		os.Exit(1)
	}

	report, ok := runConformance(v, n)
	fmt.Println(strings.Join(report, "\n"))
	if !ok {
		fmt.Println("FAIL: conformance check failed")
		os.Exit(1)
	}
	fmt.Printf("PASS: all conformance checks (%d MSE, %d QMR, %d lifecycle, plus published hash and genesis byte order)\n",
		len(n.MSECases), len(n.QMRCases), len(n.LifecycleCases))
}
