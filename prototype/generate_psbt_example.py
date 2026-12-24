"""Generate test-vectors/psbt-example.json and verify PSBT round-trip + binding.

Run from prototype/:  python3 generate_psbt_example.py
"""
import json
from pathlib import Path

from qmigrate.psbt import (
    extract_experimental_keys, make_worked_example, mse_inputs_from_psbt, parse_psbt,
)
from qmigrate.mse import MigrationIntent, ChainContext, Destination, SourceUTXO, \
    MAINNET_GENESIS, POLICY_PQ
import hashlib

OUT = Path(__file__).resolve().parent.parent / "test-vectors" / "psbt-example.json"


def main() -> None:
    raw, meta = make_worked_example()
    assert parse_psbt(raw).serialize() == raw, "PSBT round-trip mismatch"
    intent = MigrationIntent(
        intent_id=hashlib.sha256(b"qmigrate-vector-intent").digest(),
        source=SourceUTXO(hashlib.sha256(b"qmigrate-vector-src").digest(), 2, 100_000, "p2tr"),
        destination=Destination(b"\x51\x20" + hashlib.sha256(b"qmigrate-vector-spk").digest(),
                                99_000, POLICY_PQ, "SLH-DSA-128s", 1),
        fee_sats=1_000,
        context=ChainContext("mainnet", bytes.fromhex(MAINNET_GENESIS), 900_000),
        expires_at_height=900_100,
    )
    derived = mse_inputs_from_psbt(raw, intent)
    assert derived["signed_destination_matches"] is True
    assert derived["fee_sats"] == 1_000
    assert derived["destination_amount_sats"] == 99_000
    assert derived["source_amount_sats"] == 100_000
    assert extract_experimental_keys(raw)[9].hex() == meta["qmr_hash_hex"]
    meta["layer0_derived_inputs"] = {
        k: v for k, v in derived.items() if k != "unsigned_tx_raw_hex"
    }
    OUT.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT}  psbt_bytes={len(raw)}  qmr={meta['qmr_hash_hex']}")


if __name__ == "__main__":
    main()
