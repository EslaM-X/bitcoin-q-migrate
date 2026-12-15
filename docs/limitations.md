# Limitations (v0.2) — read before citing security claims

1. **Simulation cryptography.** Prototype "signatures" are HMAC-style MACs
   modelling sighash coverage. No ECDSA/Schnorr/PQ verification is
   implemented; nothing here can custody funds.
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
8. **No Regtest/consensus integration yet.** Lifecycle and envelope logic
   are model-checked and unit-tested; Bitcoin Core Regtest harness,
   fuzzing, and independent implementation reviews are roadmap items.
9. **Legacy-policy neutrality cuts both ways.** MSE-1 remains valid under
   any sunset outcome, which also means it cannot, by itself, guarantee
   that dormant exposed-key coins survive a future CRQC — that decision
   belongs to BIP-361/Hourglass debates.
10. **Statistics quoted** (exposed-key supply, P2PK totals, TPS models) are
    third-party snapshots/models cited for sizing; MSE-1 checks are
    per-UTXO and depend on none of them.
