"""Regenerate test-vectors/vectors.json deterministically.

Run from prototype/:  python3 generate_vectors.py
"""
import hashlib
import json
from pathlib import Path

from qmigrate.mse import (
    MAINNET_GENESIS, POLICY_PQ, ChainContext, Destination, MigrationIntent,
    SourceUTXO, build_receipt, canonical_destination_commitment,
    make_authorizations, MSEValidator,
)

OUT = Path(__file__).resolve().parent.parent / "test-vectors" / "vectors.json"


def main() -> None:
    ctx = ChainContext("mainnet", bytes.fromhex(MAINNET_GENESIS), 900_000)
    src = SourceUTXO(hashlib.sha256(b"qmigrate-vector-src").digest(), 2, 100_000, "p2tr")
    dst = Destination(b"\x51\x20" + hashlib.sha256(b"qmigrate-vector-spk").digest(),
                      99_000, POLICY_PQ, "SLH-DSA-128s", 1)
    it = MigrationIntent(
        intent_id=hashlib.sha256(b"qmigrate-vector-intent").digest(),
        source=src, destination=dst, fee_sats=1_000, context=ctx,
        expires_at_height=900_100,
        classical_secret=b"sim-classical", pq_secret=b"sim-pq",
    )
    result = MSEValidator().evaluate(it, make_authorizations(it))
    rcpt = build_receipt(it, hashlib.sha256(b"qmigrate-vector-migtx").digest(), 900_001, hashlib.sha256(b"qmigrate-vector-confirm-block").digest())
    vectors = {
        "description": ("Deterministic Q-Migrate test vectors. Toy MAC "
                        "signatures are simulation stand-ins, NOT production "
                        "cryptography."),
        "valid_migration": {
            "mse_passed": result.passed,
            "checks": result.checks,
            "errors": result.codes(),
            "destination_commitment": canonical_destination_commitment(dst).hex(),
            "qmr_canonical_encode_hex": rcpt.canonical_encode().hex(),
            "qmr_hash_hex": rcpt.qmr_hash().hex(),
            "source_txid": src.txid.hex(),
            "source_vout": src.vout,
            "destination_amount_sats": dst.amount_sats,
            "fee_sats": it.fee_sats,
            "policy": dst.policy,
            "algo_id": dst.algo_id,
            "algo_version": dst.algo_version,
            "network": "mainnet",
            "genesis_hash": ctx.genesis_hash.hex(),
            "genesis_hash_rpc_display": ctx.genesis_hash[::-1].hex(),
            "block_height": rcpt.block_height,
            "confirming_block_hash": rcpt.confirm_block_hash.hex(),
            "txid": rcpt.txid.hex(),
            "qmr_version": rcpt.version,
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(vectors, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT}  mse_passed={result.passed}  qmr={rcpt.qmr_hash().hex()}")


if __name__ == "__main__":
    main()
