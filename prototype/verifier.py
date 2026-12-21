"""Standalone QMR auditor verifier — second-implementation proof of concept.

Deliberately imports NOTHING from qmigrate/: it re-derives the canonical
encoding and QMRHash directly from test-vectors/vectors.json, following
specification/qmr-format.md only. Matching the reference implementation's
hash from an independent code path is the auditor-side conformance check
hunterinvariants asked for (bitcoindev, Dec 2026) before an
Applications-layer Specification BIP.

Usage:  python3 verifier.py [path/to/vectors.json]
Exit 0 = vectors verify; 1 = mismatch (details printed).
"""
import hashlib
import json
import sys
from pathlib import Path


def _lp(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + len(value).to_bytes(2, "big") + value


def verify_vectors_data(data: dict) -> list[str]:
    """Return list of mismatch descriptions (empty = vectors verify)."""
    errors: list[str] = []
    v = data.get("valid_migration", {})
    version = v.get("qmr_version")
    if version != 2:
        errors.append(f"unsupported qmr_version {version!r} (want 2)")
    genesis = bytes.fromhex(v.get("genesis_hash", ""))
    display = bytes.fromhex(v.get("genesis_hash_rpc_display", ""))
    if genesis[::-1] != display:
        errors.append("genesis internal/display byte-order mismatch")
    if len(genesis) != 32 or len(bytes.fromhex(v.get("confirming_block_hash", ""))) != 32:
        errors.append("hash field length != 32 bytes")
    encode = b"".join([
        _lp(0x01, bytes([2])),
        _lp(0x02, genesis),
        _lp(0x03, bytes.fromhex(v["source_txid"])),
        _lp(0x04, int(v["source_vout"]).to_bytes(4, "big")),
        _lp(0x05, bytes.fromhex(v["destination_commitment"])),
        _lp(0x06, v["policy"].encode()),
        _lp(0x07, v["algo_id"].encode()),
        _lp(0x08, int(v["algo_version"]).to_bytes(2, "big")),
        _lp(0x09, bytes.fromhex(v["txid"])),
        _lp(0x0A, int(v["block_height"]).to_bytes(4, "big")),
        _lp(0x0B, bytes.fromhex(v["confirming_block_hash"])),
    ])
    if encode.hex() != v.get("qmr_canonical_encode_hex"):
        errors.append("canonical encoding mismatch")
    digest = hashlib.sha256(b"QMR2" + encode).hexdigest()
    if digest != v.get("qmr_hash_hex"):
        errors.append(f"QMRHash mismatch: computed {digest}, vector {v.get('qmr_hash_hex')}")
    qmr1 = hashlib.sha256(b"QMR1" + encode).hexdigest()
    if qmr1 == v.get("qmr_hash_hex"):
        errors.append("vector hash matches QMR1 domain — v2 verifier must reject")
    return errors


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else \
        Path(__file__).resolve().parent.parent / "test-vectors" / "vectors.json"
    data = json.loads(path.read_text())
    errors = verify_vectors_data(data)
    if errors:
        print("FAIL", path)
        for e in errors:
            print(" -", e)
        return 1
    print(f"PASS {path}  qmr={data['valid_migration']['qmr_hash_hex']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
