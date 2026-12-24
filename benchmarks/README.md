# Benchmarks — published figures only (reproduced, not re-measured)

Purpose: size the design trade-offs MSE-1 must tolerate. **No new
measurements are claimed in v0.2.** Run `prototype/benchmarks_repro.py` for
the illustrative inverse-size arithmetic; the authoritative throughput
numbers are Blockstream Research's full-transaction model (average tx
2.27 inputs / 2.64 outputs, 90-day average on 2026-03-30), summarised here.

| Scheme | Sig size | Modelled throughput | Notes |
|---|---|---|---|
| Schnorr (baseline) | 64 B | ~6.5 TPS | Keeps BIP-32 unhardened derivation, MuSig, aggregation roadmap |
| SHRINCS compact (toy-proposal params) | ~580 B | up to ~3 TPS | Stateful; dedicated signing device only |
| SHRINCS compact (Dec-2025 params, 1st sig) | ~324 B | — (params differ) | Paper parameters; grows with signature count |
| SHRIMPS backup compact | ~3,000 B | — | Budget 1,000 signatures/device |
| ML-DSA-65 (FIPS 204, level 3) | 3,309 B | ~0.5 TPS | Lattice assumptions; features above lost |
| SLH-DSA-128s (FIPS 205) | 7,856 B | ~0.36 TPS | Hash-based, stateless, conservative assumptions |
| SLH-DSA reduced budget (2^40) | ~5,792 B | ~0.48 TPS | Still effectively unlimited for L1 wallets |

Takeaways for MSE-1: (1) signature choice dominates block-space economics —
hence algorithm agility with fail-closed registry, not a hard-coded pick;
(2) stateful compact paths are only safe under the §6 interlock (durable
counter, restored-device fallback); (3) MSE-1/QMR add **zero** signature
bytes (off-chain evidence), so the envelope never worsens throughput.

Future work (not claimed): sign/verify timings on constrained hardware,
Regtest validation-time measurements, memory/I-O profiles per scheme.
