# qmverify — independent Go conformance verifier

Stdlib-only Go implementation of the Q-Migrate MSE-1 predicate, v2 QMR
canonical TLV format/hash, and the ten-state lifecycle machine.

```
go run .                       # prints PASS/FAIL report, exit 0/1
go test ./...                  # full vector conformance + known-answer tests
go vet ./...
gofmt -l .
```

Optional flags: `-vectors` and `-negative` default to
`../../test-vectors/vectors.json` and `../../test-vectors/negative.json`.

Files: `qmr.go` (canonical TLV + `QMRHash` + `VerifyReceipt`), `mse.go`
(MSE-1 checks 1..9, `EvaluateOnChain`), `lifecycle.go` (transition table +
`Fire`), `main.go` (CLI), `conformance_test.go` (assertions).

QMR hash fields use Bitcoin internal byte order; the published v2 receipt hash
is `e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70`
under domain `QMR2`. Simulation MACs in the vectors are not production crypto.
