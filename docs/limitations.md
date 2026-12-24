# Limitations (v0.2.3) — read before citing security claims

1. **Simulation cryptography.** Prototype / Rust / Go / JS authorisation
   "signatures" are HMAC/SHA-256 MACs modelling sighash coverage, or
   pre-evaluated boolean predicates in `negative.json`. No ECDSA/Schnorr/PQ
   verification is implemented; nothing in `prototype/`, `implementations/` or
   `docs/demo/` can custody funds. The real `bitcoind` Regtest harness uses
   genuine Bitcoin Core signatures for the *transaction* layer only.
2. **Single-source form.** MSE-1 is specified for one source UTXO; the
   multi-input generalisation (sum amounts, bind full input set) is defined
   in prose, not yet implemented/tested.
3. **Trusted display.** Destination binding assumes the owner saw authentic
   intent data. A compromised display/phone defeats any envelope; hardware
   trusted-display mitigations are implementation duties.
4. **No malware resistance.** A device that leaks keys or forges intent
   screens is outside MSE-1's protection (stated in the threat model).
5. **Short-exposure races unsolved.** Under a live CRQC, a classical-signed
   migration spend can be front-run; MSE-1 labels this `UNKNOWN`/`CONFLICTED`
   honestly but cannot prevent it. Prevention is early migration + future
   consensus PQ spend paths.
6. **Registry is provisional.** Listed algorithms are eligible for
   evaluation, not endorsed; parameters (esp. SHRINCS-family) are non-final
   in their own research and versions here must be pinned/re-reviewed.
7. **Off-chain QMR availability** depends on wallets/auditors retaining
   receipts; loss of a receipt loses audit convenience, never funds (the
   transaction itself remains on-chain proof of the spend).
8. **Regtest status.** `regtest/harness.py` executes a REAL `bitcoind -regtest`
   reorg + competing-spend scenario when the binaries are installed; CI
   installs Bitcoin Core. On machines without `bitcoind`, the integration test
   is *skipped*, never mocked — only `TestOfflineFixtures` (byte-order and
   lifecycle fixture arithmetic) runs offline. Independent wallet
   implementations remain an open invitation (issue #5); the Rust and Go
   verifiers are independent auditor-side conformance implementations, not
   production wallets.
9. **PSBT mapping is two-layer.** Layer 0 needs no PSBT extension (derives
   MSE inputs from standard BIP-174 fields); Layer 1 `QMIGRATE-EXP` uses the
   `0xFC` proprietary namespace for **internal prototyping only** per
   BIP-174's explicit rule that `0xFC` must not carry public meanings.
10. **Bounded formal explorer.** `formal-model/model_check.py` exhaustively
    explores all 26,322 distinct bounded paths of the finite 10-state
    transition relation and asserts I1–I9. It is not an unbounded LTL/CTL
    prover over an infinite state vector; MSE-1 predicate checks are covered
    by the Python/Rust/Go/JS vector suites instead.
11. **Legacy-policy neutrality cuts both ways.** MSE-1 remains valid under
    any sunset outcome, which also means it cannot, by itself, guarantee
    that dormant exposed-key coins survive a future CRQC — that decision
    belongs to BIP-361/Hourglass debates.
12. **Statistics quoted** (exposed-key supply, P2PK totals, TPS models) are
    third-party snapshots/models cited for sizing; MSE-1 checks are
    per-UTXO and depend on none of them.
