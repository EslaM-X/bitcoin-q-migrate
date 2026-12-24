# qmverify — independent Rust conformance verifier

Zero-dependency Rust (edition 2021) verifier for Q-Migrate MSE-1, QMR v2
receipts, and the lifecycle state machine. Written from the specifications and
language-neutral conformance vectors; shares **no code, data structures, or
dependencies** with `prototype/` (Python) or any other implementation.

Modules:
- `src/sha256.rs` — pure-Rust FIPS 180-4 SHA-256 (unit tests against NIST digests).
- `src/json.rs` — strict dependency-free RFC 8259 JSON parser.
- `src/qmr.rs` — canonical TLV codec, strict validation, `QMRHash = SHA256("QMR2" || CanonicalEncode(E))`, `verify_receipt`.
- `src/mse.rs` — MSE-1 checks 1..9, fail-closed algorithm registry, policy lattice, stateful-signer interlock.
- `src/lifecycle.rs` — 10-state lifecycle transition table and replay.
- `src/conformance.rs` — shared checks over both vector files.
- `src/main.rs` — CLI report; exit 0 on full pass, 1 on any failure.

Build and run (from this directory):

```
C:\Users\dell\.cargo\bin\cargo.exe test
C:\Users\dell\.cargo\bin\cargo.exe clippy --all-targets -- -D warnings
C:\Users\dell\.cargo\bin\cargo.exe fmt --check
C:\Users\dell\.cargo\bin\cargo.exe run
```

Optional CLI paths: `cargo run -- --vectors <path> --negative <path>`.
Defaults resolve relative to the crate: `../../test-vectors/vectors.json` and
`../../test-vectors/negative.json`.

Note: QMR v2 hashes strictly require version 2 and the `"QMR2"` domain tag; a
hash computed under `"QMR1"` never verifies a v2 receipt, even if a caller
passes `QMR1` as a domain override.
