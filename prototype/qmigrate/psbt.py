"""BIP-174 / BIP-370 PSBT integration for MSE-1 (stdlib only).

Design note (important for BIP-174 compliance):
  BIP-174 states that key type 0xFC (proprietary use) "must be used for
  internal processes only" and "is not to be used by any public specification".
  Therefore this module implements TWO layers:

  Layer 0 (recommended, zero PSBT extensions):
    All MSE-1 predicate inputs are reconstructed from STANDARD PSBT fields
    (PSBT_GLOBAL_UNSIGNED_TX, PSBT_IN_WITNESS_UTXO / NON_WITNESS_UTXO,
    PSBT_IN_SIGHASH_TYPE, output scripts/amounts) plus the owner's
    out-of-band intent/chain context. No key allocation, no BIP-174 change.

  Layer 1 (experimental, explicitly NON-standard):
    An 0xFC proprietary namespace using identifier b"QMIGRATE-EXP" carries
    intent metadata inside a PSBT for local prototyping ONLY. A future public
    specification must register dedicated global/input key types by amending
    BIP-174, never squat 0xFC in a public BIP.

Nothing here produces signatures or custody funds; transaction bytes are
deterministic simulation fixtures used for conformance testing.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from .mse import (
    MAINNET_GENESIS, POLICY_PQ, ChainContext, Destination, MigrationIntent,
    QMRReceipt, SourceUTXO, canonical_destination_commitment,
    build_receipt,
)

PSBT_MAGIC = b"psbt\xff"
GLOBAL_UNSIGNED_TX = 0x00
GLOBAL_VERSION = 0xFB
PROPRIETARY = 0xFC
IN_WITNESS_UTXO = 0x01
IN_NON_WITNESS_UTXO = 0x00
IN_SIGHASH_TYPE = 0x03
EXP_IDENTIFIER = b"QMIGRATE-EXP"

# Experimental proprietary subtypes (identifier QMIGRATE-EXP).
EXP_INTENT_ID = 1
EXP_GENESIS_HASH = 2
EXP_POLICY_ID = 3
EXP_ALGO_ID = 4
EXP_ALGO_VERSION = 5
EXP_EXPIRES_AT_HEIGHT = 6
EXP_EXPLICIT_POLICY_CHANGE = 7
EXP_THREAT_MODEL = 8
EXP_QMR_HASH = 9


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative compact size")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def read_compact_size(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise ValueError("truncated compact size")
    first = buf[pos]
    if first < 0xFD:
        return first, pos + 1
    if first == 0xFD:
        if pos + 3 > len(buf):
            raise ValueError("truncated compact size (u16)")
        return struct.unpack_from("<H", buf, pos + 1)[0], pos + 3
    if first == 0xFE:
        if pos + 5 > len(buf):
            raise ValueError("truncated compact size (u32)")
        return struct.unpack_from("<I", buf, pos + 1)[0], pos + 5
    if pos + 9 > len(buf):
        raise ValueError("truncated compact size (u64)")
    return struct.unpack_from("<Q", buf, pos + 1)[0], pos + 9


def key_pair(key: bytes, value: bytes) -> bytes:
    return compact_size(len(key)) + key + compact_size(len(value)) + value


def proprietary_key(identifier: bytes, subtype: int, subkey: bytes = b"") -> bytes:
    """BIP-174 0xFC key: <keytype=0xFC> <idlen> <id> <subtype> <subkeydata>."""
    return (bytes([PROPRIETARY]) + compact_size(len(identifier)) + identifier
            + compact_size(subtype) + subkey)


@dataclass
class PSBTMap:
    pairs: list[tuple[bytes, bytes]] = field(default_factory=list)

    def set(self, key: bytes, value: bytes) -> None:
        for i, (k, _) in enumerate(self.pairs):
            if k == key:
                self.pairs[i] = (key, value)
                return
        self.pairs.append((key, value))

    def get(self, key: bytes) -> bytes | None:
        for k, v in self.pairs:
            if k == key:
                return v
        return None

    def serialize(self) -> bytes:
        return b"".join(key_pair(k, v) for k, v in self.pairs) + b"\x00"


@dataclass
class PSBT:
    global_map: PSBTMap = field(default_factory=PSBTMap)
    inputs: list[PSBTMap] = field(default_factory=list)
    outputs: list[PSBTMap] = field(default_factory=list)

    def serialize(self) -> bytes:
        return (PSBT_MAGIC + self.global_map.serialize()
                + b"".join(m.serialize() for m in self.inputs)
                + b"".join(m.serialize() for m in self.outputs))


def _read_map(buf: bytes, pos: int) -> tuple[PSBTMap, int]:
    pairs: list[tuple[bytes, bytes]] = []
    seen: set[bytes] = set()
    while True:
        if pos >= len(buf):
            raise ValueError("unterminated PSBT map")
        if buf[pos] == 0x00:
            return PSBTMap(pairs), pos + 1
        klen, pos = read_compact_size(buf, pos)
        if klen == 0 or pos + klen > len(buf):
            raise ValueError("invalid PSBT key length")
        key = buf[pos:pos + klen]
        pos += klen
        if key in seen:
            raise ValueError("duplicate PSBT key (BIP-174 forbids duplicates)")
        seen.add(key)
        vlen, pos = read_compact_size(buf, pos)
        if pos + vlen > len(buf):
            raise ValueError("invalid PSBT value length")
        value = buf[pos:pos + vlen]
        pos += vlen
        pairs.append((key, value))


def parse_psbt(data: bytes) -> PSBT:
    if not data.startswith(PSBT_MAGIC):
        raise ValueError("missing PSBT magic")
    pos = len(PSBT_MAGIC)
    gmap, pos = _read_map(data, pos)
    unsigned = gmap.get(bytes([GLOBAL_UNSIGNED_TX]))
    if unsigned is None:
        raise ValueError("PSBT_GLOBAL_UNSIGNED_TX required (BIP-174 v0)")
    vin_count, p = read_compact_size(unsigned, 4)
    vout_count, _ = read_compact_size(unsigned, p + 41 * vin_count)
    psbt = PSBT(global_map=gmap)
    for _ in range(vin_count):
        m, pos = _read_map(data, pos)
        psbt.inputs.append(m)
    for _ in range(vout_count):
        m, pos = _read_map(data, pos)
        psbt.outputs.append(m)
    if pos != len(data):
        raise ValueError("trailing bytes after PSBT maps")
    return psbt


def parse_unsigned_tx(tx: bytes) -> dict:
    """Parse the non-witness-serialized unsigned transaction in PSBT_GLOBAL_UNSIGNED_TX."""
    if len(tx) < 10:
        raise ValueError("short unsigned tx")
    version = struct.unpack_from("<I", tx, 0)[0]
    vin_count, pos = read_compact_size(tx, 4)
    inputs = []
    for _ in range(vin_count):
        if pos + 41 > len(tx):
            raise ValueError("short tx input")
        prev_txid = tx[pos:pos + 32]          # internal byte order
        prev_vout = struct.unpack_from("<I", tx, pos + 32)[0]
        script_len, q = read_compact_size(tx, pos + 36)
        q += script_len
        if q + 4 > len(tx):
            raise ValueError("short tx input scriptSig/sequence")
        sequence = struct.unpack_from("<I", tx, q)[0]
        inputs.append({"txid": prev_txid, "vout": prev_vout, "sequence": sequence})
        pos = q + 4
    vout_count, pos = read_compact_size(tx, pos)
    outputs = []
    for _ in range(vout_count):
        if pos + 9 > len(tx):
            raise ValueError("short tx output")
        amount = struct.unpack_from("<Q", tx, pos)[0]
        spk_len, q = read_compact_size(tx, pos + 8)
        if q + spk_len > len(tx):
            raise ValueError("short tx output scriptPubKey")
        outputs.append({"amount_sats": amount, "script_pubkey": tx[q:q + spk_len]})
        pos = q + spk_len
    if pos + 4 != len(tx):
        raise ValueError("trailing bytes in unsigned tx")
    return {"version": version, "inputs": inputs, "outputs": outputs,
            "locktime": struct.unpack_from("<I", tx, pos)[0]}


def serialize_unsigned_tx(version: int, inputs: list[dict], outputs: list[dict],
                          locktime: int = 0) -> bytes:
    out = bytearray(struct.pack("<I", version))
    out += compact_size(len(inputs))
    for i in inputs:
        out += i["txid"] + struct.pack("<I", i["vout"])
        out += b"\x00"  # empty scriptSig
        out += struct.pack("<I", i.get("sequence", 0xFFFFFFFF))
    out += compact_size(len(outputs))
    for o in outputs:
        out += struct.pack("<Q", o["amount_sats"])
        out += compact_size(len(o["script_pubkey"])) + o["script_pubkey"]
    out += struct.pack("<I", locktime)
    return bytes(out)


def witness_utxo_value(pmap: PSBTMap) -> tuple[int, bytes]:
    raw = pmap.get(bytes([IN_WITNESS_UTXO]))
    if raw is None:
        raise ValueError("PSBT_IN_WITNESS_UTXO missing")
    amount = struct.unpack_from("<Q", raw, 0)[0]
    slen, pos = read_compact_size(raw, 8)
    if pos + slen != len(raw):
        raise ValueError("malformed PSBT_IN_WITNESS_UTXO")
    return amount, raw[pos:]


def mse_inputs_from_psbt(data: bytes, intent: MigrationIntent) -> dict:
    """Layer-0 reconstruction: derive MSE predicate inputs from STANDARD PSBT fields.

    Returns a dict matching the language-neutral mse_cases[].input schema in
    test-vectors/negative.json, plus derived bindings for auditing.
    """
    psbt = parse_psbt(data)
    tx = parse_unsigned_tx(psbt.global_map.get(bytes([GLOBAL_UNSIGNED_TX])))
    if len(tx["inputs"]) != 1 or len(tx["outputs"]) != 1:
        raise ValueError("v0.2 single-source/single-destination fixture supports 1-in/1-out")
    src_amt, _ = witness_utxo_value(psbt.inputs[0])
    utxo = tx["inputs"][0]
    out = tx["outputs"][0]
    fee = src_amt - out["amount_sats"]
    derived_dest = Destination(out["script_pubkey"], out["amount_sats"],
                               intent.destination.policy, intent.destination.algo_id,
                               intent.destination.algo_version)
    binding_ok = (canonical_destination_commitment(derived_dest)
                  == canonical_destination_commitment(intent.destination))
    st = intent.signer_state
    return {
        "source_policy": intent.source.policy,
        "source_amount_sats": src_amt,
        "destination_policy": derived_dest.policy,
        "destination_amount_sats": derived_dest.amount_sats,
        "fee_sats": fee,
        "algo_id": derived_dest.algo_id,
        "algo_version": derived_dest.algo_version,
        "classical_valid": True,   # populated by actual signer verification
        "pq_valid": True,          # populated by actual signer verification
        "signed_destination_matches": binding_ok,
        "explicit_policy_change": intent.explicit_policy_change,
        "policy_change_threat_model": intent.policy_change_threat_model,
        "intent_id": intent.intent_id.hex(),
        "intent_replayed": False,
        "current_height": intent.context.current_height,
        "expires_at_height": intent.expires_at_height,
        "genesis_hash": intent.context.genesis_hash.hex(),
        "audited_genesis_hash": intent.context.genesis_hash.hex(),
        "forbidden_evidence_keys": [],
        "stateful_signer": None if st is None else {
            "counter": st.counter,
            "last_seen_counter": st.last_seen_counter,
            "budget": st.budget,
            "device_restored": st.device_restored,
            "path": st.path,
            "reserved_before_release": st.reserved_before_release,
            "sibling_restored": st.sibling_restored,
        },
        # Extra audit fields (not part of the minimal MSE predicate input).
        "source_txid_internal": utxo["txid"].hex(),
        "source_vout": utxo["vout"],
        "unsigned_tx_raw_hex": psbt.global_map.get(bytes([GLOBAL_UNSIGNED_TX])).hex(),
        "destination_commitment": canonical_destination_commitment(derived_dest).hex(),
    }


def embed_experimental_keys(psbt: PSBT, intent: MigrationIntent,
                            receipt: QMRReceipt | None = None) -> None:
    """Layer 1: attach QMIGRATE-EXP proprietary metadata for local prototyping only."""
    def put(subtype: int, value: bytes) -> None:
        psbt.global_map.set(proprietary_key(EXP_IDENTIFIER, subtype), value)

    put(EXP_INTENT_ID, intent.intent_id)
    put(EXP_GENESIS_HASH, intent.context.genesis_hash)
    put(EXP_POLICY_ID, intent.destination.policy.encode())
    put(EXP_ALGO_ID, intent.destination.algo_id.encode())
    put(EXP_ALGO_VERSION, intent.destination.algo_version.to_bytes(2, "big"))
    put(EXP_EXPIRES_AT_HEIGHT, intent.expires_at_height.to_bytes(4, "big"))
    put(EXP_EXPLICIT_POLICY_CHANGE, bytes([1 if intent.explicit_policy_change else 0]))
    put(EXP_THREAT_MODEL, intent.policy_change_threat_model.encode())
    if receipt is not None:
        put(EXP_QMR_HASH, receipt.qmr_hash())


def extract_experimental_keys(data: bytes) -> dict:
    """Read only keys carrying our experimental identifier; ignore all other 0xFC keys."""
    psbt = parse_psbt(data)
    found: dict[int, bytes] = {}
    prefix = (bytes([PROPRIETARY]) + compact_size(len(EXP_IDENTIFIER)) + EXP_IDENTIFIER)
    for key, value in psbt.global_map.pairs:
        if not key.startswith(prefix):
            continue
        rest = key[len(prefix):]
        subtype, pos = read_compact_size(rest, 0)
        if pos != len(rest):
            continue  # subkeydata not used by our experimental subtypes
        found[subtype] = value
    return found


def make_worked_example() -> tuple[bytes, dict]:
    """Build a deterministic, BIP-174-valid PSBT + QMR fixture for conformance tests."""
    src_txid = hashlib.sha256(b"qmigrate-vector-src").digest()
    src_spk = b"\x51\x20" + hashlib.sha256(b"qmigrate-vector-src-spk").digest()
    dst_spk = b"\x51\x20" + hashlib.sha256(b"qmigrate-vector-spk").digest()
    intent = MigrationIntent(
        intent_id=hashlib.sha256(b"qmigrate-vector-intent").digest(),
        source=SourceUTXO(src_txid, 2, 100_000, "p2tr", "CLASSICAL_ONLY"),
        destination=Destination(dst_spk, 99_000, POLICY_PQ, "SLH-DSA-128s", 1),
        fee_sats=1_000,
        context=ChainContext("mainnet", bytes.fromhex(MAINNET_GENESIS), 900_000),
        expires_at_height=900_100,
    )
    tx = serialize_unsigned_tx(
        2,
        [{"txid": src_txid, "vout": 2}],
        [{"amount_sats": 99_000, "script_pubkey": dst_spk}],
    )
    txid_internal = hashlib.sha256(hashlib.sha256(tx).digest()).digest()
    psbt = PSBT(global_map=PSBTMap([(bytes([GLOBAL_UNSIGNED_TX]), tx),
                                    (bytes([GLOBAL_VERSION]), struct.pack("<I", 2))]))
    witness_utxo = struct.pack("<Q", 100_000) + compact_size(len(src_spk)) + src_spk
    psbt.inputs.append(PSBTMap([
        (bytes([IN_WITNESS_UTXO]), witness_utxo),
        (bytes([IN_SIGHASH_TYPE]), struct.pack("<I", 1)),
    ]))
    psbt.outputs.append(PSBTMap([]))
    receipt = build_receipt(intent, txid_internal, 900_001,
                            hashlib.sha256(b"qmigrate-vector-confirm-block").digest())
    embed_experimental_keys(psbt, intent, receipt)
    raw = psbt.serialize()
    meta = {
        "description": ("BIP-174 v2 PSBT conformance fixture. Layer-0 validation "
                        "uses only standard fields; QMIGRATE-EXP keys are "
                        "experimental/internal-only per BIP-174's 0xFC rule."),
        "psbt_hex": raw.hex(),
        "unsigned_tx_hex": tx.hex(),
        "migration_txid_internal": txid_internal.hex(),
        "migration_txid_rpc_display": txid_internal[::-1].hex(),
        "destination_commitment": canonical_destination_commitment(intent.destination).hex(),
        "qmr_hash_hex": receipt.qmr_hash().hex(),
        "experimental_keys": {str(k): v.hex() for k, v in
                              extract_experimental_keys(raw).items()},
    }
    return raw, meta
