"""Reproduce the throughput comparison in benchmarks/README.md.

Inputs are published signature sizes (Blockstream Research, May 2026 toy
proposal; SHRINCS Dec 2025 paper). This script only does arithmetic:
relative throughput normalised to Schnorr's cited ~6.5 TPS baseline assumes
signature bytes dominate the difference — an approximation, labelled as such
in benchmarks/README.md. No new measurements are claimed.
"""
import json

SCHNORR_TPS = 6.5
SCHNORR_SIG = 64

# signature bytes, space weight of a Schnorr input ~= 64B sig (approx.)
CANDIDATES = {
    "Schnorr (baseline, per Blockstream)": 64,
    "SHRINCS compact, first signature (Dec 2025 params)": 324,
    "SHRINCS compact (May 2026 toy-proposal params)": 580,
    "SHRIMPS backup-device compact (toy proposal)": 3000,
    "ML-DSA-65 (NIST level 3, signature only)": 3309,
    "SHRINCS stateless fallback (toy proposal)": 4336,
    "SLH-DSA-128s (NIST FIPS 205)": 7856,
    "SLH-DSA reduced-budget variant (toy proposal)": 5792,
}


def main() -> None:
    print(f"{'scheme':<58} {'sig B':>7} {'vs Schnorr':>11} {'~TPS*':>7}")
    for name, size in CANDIDATES.items():
        rel = size / SCHNORR_SIG
        # crude model: throughput scales inversely with sig bytes once sigs
        # dominate block weight; Schnorr baseline anchored at 6.5 TPS.
        tps = SCHNORR_TPS * SCHNORR_SIG / size
        print(f"{name:<58} {size:>7} {rel:>10.1f}x {tps:>7.2f}")
    print("\n* illustrative inverse-size model anchored to the published "
          "Schnorr baseline;\n  Blockstream's own full-transaction model "
          "gives SLH-DSA ~0.36 TPS and SHRINCS compact up to ~3 TPS.")


if __name__ == "__main__":
    main()
