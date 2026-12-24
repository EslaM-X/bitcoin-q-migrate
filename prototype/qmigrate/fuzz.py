"""Deterministic property-based fuzzing for QMR TLV, MSE-1 and lifecycle.

Stdlib only; no external fuzz framework required. A fixed seed makes every
run reproducible in CI. This module also exposes strict_canonical_decode(),
the normative fail-closed QMR v2 TLV decoder used by the conformance tests.
"""
from __future__ import annotations

import hashlib
import random

from .mse import (
    FORBIDDEN_EVIDENCE_KEYS, QMRReceipt, State, StateMachine, TRANSITIONS,
)

# Field id -> exact byte length (None = non-empty ASCII identifier).
QMR_FIELD_LENGTHS: dict[int, int | None] = {
    0x01: 1,
    0x02: 32,
    0x03: 32,
    0x04: 4,
    0x05: 32,
    0x06: None,
    0x07: None,
    0x08: 2,
    0x09: 32,
    0x0A: 4,
    0x0B: 32,
}


class QMRFormatError(ValueError):
    """Raised for any non-canonical / malicious QMR TLV byte string."""


def strict_canonical_decode(raw: bytes) -> dict[int, bytes]:
    """Fail-closed QMR v2 decoder matching specification/qmr-format.md.

    Rejects: truncated TLV, unknown field id, non-increasing ids, wrong field
    length, missing mandatory field, version != 2, non-ASCII id strings,
    trailing bytes.
    """
    fields: dict[int, bytes] = {}
    pos = 0
    last_id = -1
    while pos < len(raw):
        if pos + 3 > len(raw):
            raise QMRFormatError("truncated TLV header")
        fid = raw[pos]
        length = int.from_bytes(raw[pos + 1:pos + 3], "big")
        pos += 3
        if fid <= last_id:
            raise QMRFormatError("field ids must be strictly increasing")
        last_id = fid
        if fid not in QMR_FIELD_LENGTHS:
            raise QMRFormatError(f"unknown field id 0x{fid:02x}")
        if pos + length > len(raw):
            raise QMRFormatError("truncated TLV value")
        value = raw[pos:pos + length]
        pos += length
        expected = QMR_FIELD_LENGTHS[fid]
        if expected is not None and length != expected:
            raise QMRFormatError(f"field 0x{fid:02x} length {length} != {expected}")
        if fid in (0x06, 0x07):
            if not value or not all(32 <= b < 127 for b in value):
                raise QMRFormatError(f"field 0x{fid:02x} must be non-empty ASCII")
        fields[fid] = value
    if set(fields) != set(QMR_FIELD_LENGTHS):
        raise QMRFormatError("missing mandatory v2 fields")
    if fields[0x01] != b"\x02":
        raise QMRFormatError("version field != 2")
    return fields


def strict_evidence_scan(evidence: dict) -> list[str]:
    """Defence-in-depth key AND value scan for secret-bearing material.

    MSE-1 check 9 uses an allow-list of QMR fields plus this deny-list scan
    over both keys and values (hex/ASCII encoded seeds, mnemonics, xprivs).
    """
    hits: list[str] = []
    for key, value in evidence.items():
        k = str(key).lower()
        if k in FORBIDDEN_EVIDENCE_KEYS:
            hits.append(f"key:{k}")
        try:
            text = value.decode("utf-8", errors="ignore").lower() if isinstance(value, bytes) \
                else str(value).lower()
        except Exception:  # pragma: no cover - defensive
            continue
        if any(marker in text for marker in ("xprv", "mnemonic", "seed phrase", "private key")):
            hits.append(f"value:{k}")
    return sorted(set(hits))


def valid_receipt_fixture() -> QMRReceipt:
    return QMRReceipt(
        version=2,
        genesis_hash=bytes.fromhex(
            "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"),
        source_txid=bytes.fromhex(
            "5a2aa70a66073cb3e21e8ed0e965fd547dfea1bf568617ccd83bf55e7561afa4"),
        source_vout=2,
        destination_commitment=bytes.fromhex(
            "ceb5f103459733492422415f17c8bf03e3aac8bb517b226c796b92ddd0a30294"),
        policy_id="PQ_ONLY",
        algo_id="SLH-DSA-128s",
        algo_version=1,
        txid=bytes.fromhex(
            "d5db7da175c94cc707ff01d04bc0b1905d34b02852166cfa8e53513a632dda37"),
        block_height=900001,
        confirm_block_hash=bytes.fromhex(
            "361fba56e6866679c86939901ab205925a2fee5a4e3a3ea84024060d15e0cec9"),
    )


def fuzz_tlv(iterations: int = 2000, seed: int = 20261224) -> dict[str, int]:
    rng = random.Random(seed)
    base = valid_receipt_fixture().canonical_encode()
    stats = {"accepted": 0, "rejected": 0, "roundtrip": 0}

    # 1. Pure random byte strings must never crash; decode is total.
    for _ in range(iterations // 4):
        raw = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 96)))
        try:
            fields = strict_canonical_decode(raw)
            assert _reencode(fields) == raw
            assert hashlib.sha256(b"QMR2" + raw).digest() == \
                hashlib.sha256(b"QMR2" + _reencode(fields)).digest()
            stats["accepted"] += 1
        except QMRFormatError:
            stats["rejected"] += 1

    # 2. Single-byte mutations of a valid canonical receipt.
    for _ in range(iterations // 2):
        b = bytearray(base)
        idx = rng.randrange(len(b))
        b[idx] ^= 1 << rng.randrange(8)
        raw = bytes(b)
        try:
            fields = strict_canonical_decode(raw)
            assert _reencode(fields) == raw
            stats["accepted"] += 1
        except QMRFormatError:
            stats["rejected"] += 1

    # 3. Truncations, extensions and field reorderings.
    for _ in range(iterations // 4):
        mode = rng.choice(("truncate", "append", "swap", "duplicate"))
        raw = bytearray(base)
        if mode == "truncate":
            raw = raw[:rng.randrange(0, len(raw))]
        elif mode == "append":
            raw += bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 8)))
        elif mode == "swap":
            # Swap two adjacent TLV records (breaks strictly increasing ids).
            a, b_ = 0, 3 + 1
            if len(raw) > b_ + 3:
                first_len = int.from_bytes(raw[1:3], "big")
                second_len = int.from_bytes(raw[b_ + 1:b_ + 3], "big")
                rec2 = bytes(raw[b_:b_ + 3 + second_len])
                rec1 = bytes(raw[0:3 + first_len])
                raw = bytearray(rec2 + rec1 + raw[b_ + 3 + second_len:])
        elif mode == "duplicate":
            rec1 = bytes(raw[0:3 + int.from_bytes(raw[1:3], "big")])
            raw += rec1
        try:
            fields = strict_canonical_decode(bytes(raw))
            assert _reencode(fields) == bytes(raw)
            stats["accepted"] += 1
            stats["roundtrip"] += 1
        except QMRFormatError:
            stats["rejected"] += 1
    return stats


def _reencode(fields: dict[int, bytes]) -> bytes:
    return b"".join(bytes([fid]) + len(val).to_bytes(2, "big") + val
                    for fid, val in sorted(fields.items()))


def fuzz_lifecycle(iterations: int = 1000, seed: int = 20261224) -> dict[str, int]:
    rng = random.Random(seed)
    events = [ev for edges in TRANSITIONS.values() for ev in edges]
    stats = {"legal": 0, "illegal": 0, "reorg_recovered": 0}

    for _ in range(iterations):
        sm = StateMachine()
        for _ in range(rng.randint(1, 18)):
            ev = rng.choice(events)
            before = sm.state
            try:
                nxt = sm.fire(ev)
                assert nxt is TRANSITIONS[before][ev]
                assert nxt in set(State)
                if before in (State.CONFIRMED, State.VERIFIED, State.RECONCILED) \
                        and ev == "reorg_orphaned":
                    assert nxt is State.UNKNOWN
                stats["legal"] += 1
            except ValueError:
                assert ev not in TRANSITIONS[before]
                stats["illegal"] += 1
    # Explicit rebound property: every reorg-capable state can withdraw to
    # UNKNOWN and later return to RECONCILED with fresh verification.
    for start in (State.CONFIRMED, State.VERIFIED, State.RECONCILED):
        sm = StateMachine()
        sm.state = start
        sm.fire("reorg_orphaned")
        assert sm.state is State.UNKNOWN
        for ev in ("confirmed", "verify_ok", "reconcile_ok"):
            sm.fire(ev)
        assert sm.state is State.RECONCILED
        stats["reorg_recovered"] += 1
    return stats
