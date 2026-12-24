package main

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"testing"
)

const (
	vectorsPath  = "../../test-vectors/vectors.json"
	negativePath = "../../test-vectors/negative.json"
)

func loadVectors(t *testing.T) (vectorsFile, negativeFile) {
	t.Helper()
	var v vectorsFile
	var n negativeFile
	if err := loadJSON(vectorsPath, &v); err != nil {
		t.Fatalf("load %s: %v", vectorsPath, err)
	}
	if err := loadJSON(negativePath, &n); err != nil {
		t.Fatalf("load %s: %v", negativePath, err)
	}
	return v, n
}

func TestSHA256KnownAnswers(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"QMR2", "40265175443747d1740116bce44c4301212cdbcff493283bdea24ccd43a48d41"},
	}
	for _, c := range cases {
		sum := sha256.Sum256([]byte(c.input))
		got := hex.EncodeToString(sum[:])
		if got != c.want {
			t.Errorf("SHA256(%q) = %s, want %s", c.input, got, c.want)
		}
	}
}

func TestPublishedQMRHashAndGenesisByteOrder(t *testing.T) {
	v, _ := loadVectors(t)
	internal, err := internalFromDisplayHex(MainnetGenesisDisplay)
	if err != nil {
		t.Fatal(err)
	}
	if internal != v.ValidMigration.GenesisHash {
		t.Errorf("internal genesis = %s, want %s", internal, v.ValidMigration.GenesisHash)
	}
	if v.ValidMigration.GenesisHashRPCDisplay != MainnetGenesisDisplay {
		t.Errorf("RPC display genesis = %s, want %s", v.ValidMigration.GenesisHashRPCDisplay, MainnetGenesisDisplay)
	}
	if internalFrom, err := internalFromDisplayHex(v.ValidMigration.GenesisHashRPCDisplay); err != nil || internalFrom != v.ValidMigration.GenesisHash {
		t.Errorf("vector display -> internal = %s (%v)", internalFrom, err)
	}

	raw, err := hex.DecodeString(v.ValidMigration.QMRCanonicalEncodeHex)
	if err != nil {
		t.Fatal(err)
	}
	if got := QMRHash(raw); got != PublishedQMRHash || got != v.ValidMigration.QMRHashHex {
		t.Errorf("QMRHash = %s, want %s", got, PublishedQMRHash)
	}
	version := v.ValidMigration.QMRVersion
	if !VerifyReceipt(v.ValidMigration.QMRCanonicalEncodeHex, &version, "", PublishedQMRHash) {
		t.Error("published v2 receipt failed verification")
	}

	// Canonical encode/decode round trip.
	r, err := DecodeQMR(raw)
	if err != nil {
		t.Fatalf("DecodeQMR: %v", err)
	}
	reencoded, err := r.CanonicalEncode()
	if err != nil {
		t.Fatalf("CanonicalEncode: %v", err)
	}
	if hex.EncodeToString(reencoded) != v.ValidMigration.QMRCanonicalEncodeHex {
		t.Error("canonical re-encoding differs from vector")
	}
	if hex.EncodeToString(r.GenesisHash[:]) != v.ValidMigration.GenesisHash ||
		hex.EncodeToString(r.ConfirmBlockHash[:]) != v.ValidMigration.ConfirmingBlockHash ||
		r.Version != QMRVersion {
		t.Error("decoded receipt fields do not match vector")
	}
}

func TestQMR1DomainRejection(t *testing.T) {
	v, _ := loadVectors(t)
	raw, err := hex.DecodeString(v.ValidMigration.QMRCanonicalEncodeHex)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(DomainHash("QMR1", raw)) == PublishedQMRHash {
		t.Error("QMR1 domain unexpectedly matched the v2 QMRHash")
	}
	version := QMRVersion
	if VerifyReceipt(v.ValidMigration.QMRCanonicalEncodeHex, &version, "QMR1", PublishedQMRHash) {
		t.Error("QMR1 domain must be rejected")
	}
}

func TestStrictQMRValidation(t *testing.T) {
	v, _ := loadVectors(t)
	good, err := hex.DecodeString(v.ValidMigration.QMRCanonicalEncodeHex)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeQMR(good); err != nil {
		t.Fatalf("valid receipt rejected: %v", err)
	}

	// Wrong version in field 0x01.
	badVersion := append([]byte(nil), good...)
	badVersion[3] = 1
	if _, err := DecodeQMR(badVersion); err == nil {
		t.Error("version 1 accepted")
	}
	// Trailing byte.
	if _, err := DecodeQMR(append(append([]byte(nil), good...), 0xFF)); err == nil {
		t.Error("trailing byte accepted")
	}
	// Truncated value of field 0x0B.
	if _, err := DecodeQMR(good[:len(good)-1]); err == nil {
		t.Error("truncated receipt accepted")
	}
	// Out-of-order field: place 0x0B before 0x01.
	lastTLV := good[len(good)-35:] // 3-byte TLV header + 32-byte hash
	outOfOrder := append(append([]byte(nil), lastTLV...), good[:len(good)-35]...)
	if _, err := DecodeQMR(outOfOrder); err == nil {
		t.Error("out-of-order field accepted")
	}
	// Unknown field id appended as a well-formed TLV entry.
	unknown := append(append([]byte(nil), good...), 0xFF, 0x00, 0x01, 0xAA)
	if _, err := DecodeQMR(unknown); err == nil {
		t.Error("unknown field id accepted")
	}
	// Missing final field 0x0B.
	if _, err := DecodeQMR(good[:len(good)-35]); err == nil {
		t.Error("missing field 0x0B accepted")
	}
}

func TestValidMigrationMSE(t *testing.T) {
	v, _ := loadVectors(t)
	m := v.ValidMigration
	in := MSEInput{
		AlgoID:                   m.AlgoID,
		AlgoVersion:              m.AlgoVersion,
		AuditedGenesisHash:       m.GenesisHash,
		ClassicalValid:           true,
		CurrentHeight:            int64(m.BlockHeight) - 1,
		DestinationAmountSats:    m.DestinationAmount,
		DestinationPolicy:        m.Policy,
		ExpiresAtHeight:          int64(m.BlockHeight) + 100,
		FeeSats:                  m.FeeSats,
		GenesisHash:              m.GenesisHash,
		IntentID:                 "49ca5413f88fda469c466ebe4f5715578b94530b9e651f5714d0d83e8e07f41a",
		PQValid:                  true,
		SignedDestinationMatches: true,
		SourceAmountSats:         m.DestinationAmount + m.FeeSats,
		SourcePolicy:             PolicyClassical,
		StatefulSigner:           nil,
	}
	got := EvaluateOnChain(in)
	if !got.Passed || len(got.Errors) != 0 {
		t.Errorf("valid_migration MSE failed: errors=%v checks=%v", got.ErrorCodes(), got.Checks)
	}
	for name, want := range m.Checks {
		if got.Checks[name] != want {
			t.Errorf("valid_migration check %s = %v, want %v", name, got.Checks[name], want)
		}
	}
}

func TestMSECasesExact(t *testing.T) {
	_, n := loadVectors(t)
	for _, c := range n.MSECases {
		t.Run(c.ID, func(t *testing.T) {
			got := EvaluateOnChain(c.Input)
			if got.Passed != c.Expected.Passed {
				t.Errorf("passed = %v, want %v", got.Passed, c.Expected.Passed)
			}
			if !reflect.DeepEqual(got.ErrorCodes(), c.Expected.ErrorCodes) {
				t.Errorf("error_codes = %v, want %v", got.ErrorCodes(), c.Expected.ErrorCodes)
			}
			if !reflect.DeepEqual(got.Checks, c.Expected.Checks) {
				t.Errorf("checks = %v, want %v", got.Checks, c.Expected.Checks)
			}
		})
	}
}

func TestQMRCases(t *testing.T) {
	_, n := loadVectors(t)
	for _, c := range n.QMRCases {
		t.Run(c.ID, func(t *testing.T) {
			got := VerifyReceipt(c.CanonicalEncodeHex, c.VersionByte, c.Domain, c.ExpectedHashHex)
			if got != c.ExpectVerify {
				t.Errorf("VerifyReceipt = %v, want %v", got, c.ExpectVerify)
			}
		})
	}
}

func TestLifecycleCases(t *testing.T) {
	_, n := loadVectors(t)
	for _, c := range n.LifecycleCases {
		t.Run(c.ID, func(t *testing.T) {
			state, history, illegal, valid := RunLifecycle(c.Events)
			if c.ExpectedIllegal != nil && *c.ExpectedIllegal {
				if valid {
					t.Errorf("expected illegal transition, but sequence completed in %s", state)
				}
				return
			}
			if !valid {
				t.Errorf("illegal transition on event %q at state history %v", illegal, history)
				return
			}
			if state != c.ExpectedState {
				t.Errorf("final state = %s, want %s", state, c.ExpectedState)
			}
			if !reflect.DeepEqual(history, c.FinalHistory) {
				t.Errorf("history = %v, want %v", history, c.FinalHistory)
			}
			if c.ExpectReconciled != nil && (state == StateReconciled) != *c.ExpectReconciled {
				t.Errorf("reconciled = %v, want %v", state == StateReconciled, *c.ExpectReconciled)
			}
		})
	}
}

func TestFireTableInvariants(t *testing.T) {
	if len(transitions) != 10 {
		t.Fatalf("transition table has %d states, want 10", len(transitions))
	}
	for _, terminal := range []string{StateRejected, StateConflicted} {
		for ev := range transitions[StateDiscovered] {
			if _, ok := Fire(terminal, ev); ok {
				t.Errorf("terminal state %s accepts %s", terminal, ev)
			}
		}
	}
	for _, state := range []string{StateConfirmed, StateVerified, StateReconciled} {
		for _, ev := range []string{"reorg_orphaned", "reorg_competing_confirmed", "reorg_replaced_with_tx"} {
			if _, ok := Fire(state, ev); !ok {
				t.Errorf("state %s missing reorg event %s", state, ev)
			}
		}
	}
	if _, ok := Fire(StateDiscovered, "verify_ok"); ok {
		t.Error("path skips confirmation")
	}
	if _, ok := Fire("BOGUS", "prepare"); ok {
		t.Error("unknown state accepted")
	}
}

func TestFullConformanceReport(t *testing.T) {
	v, n := loadVectors(t)
	report, ok := runConformance(v, n)
	if !ok {
		t.Fatalf("conformance report failed:\n%v", report)
	}
}
