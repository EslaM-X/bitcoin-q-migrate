"""Tests for BIP-174 PSBT integration (Layer 0 + experimental Layer 1)."""
import json
import struct
import unittest
from pathlib import Path

from qmigrate.mse import (
    MAINNET_GENESIS, POLICY_PQ, ChainContext, Destination, MigrationIntent,
    MSEValidator, SourceUTXO, canonical_destination_commitment,
    make_authorizations,
)
from qmigrate.psbt import (
    GLOBAL_UNSIGNED_TX, IN_WITNESS_UTXO, PSBT, PSBTMap,
    compact_size, extract_experimental_keys, make_worked_example,
    mse_inputs_from_psbt, parse_psbt, parse_unsigned_tx, proprietary_key,
    read_compact_size, serialize_unsigned_tx, witness_utxo_value,
)
from verifier import verify_vectors_data

ROOT = Path(__file__).resolve().parent.parent


class TestPSBTEncoding(unittest.TestCase):
    def test_compact_size_boundaries(self):
        for n in (0, 1, 0xFC, 0xFD, 0xFF, 0x100, 0xFFFF, 0x10000,
                  0xFFFFFFFF, 0x100000000):
            enc = compact_size(n)
            got, end = read_compact_size(enc, 0)
            self.assertEqual((got, end), (n, len(enc)))

    def test_worked_example_roundtrip_and_layer0_derivation(self):
        raw, meta = make_worked_example()
        psbt = parse_psbt(raw)
        self.assertEqual(psbt.serialize(), raw)
        tx = parse_unsigned_tx(psbt.global_map.get(bytes([GLOBAL_UNSIGNED_TX])))
        self.assertEqual(tx["version"], 2)
        self.assertEqual(tx["inputs"][0]["vout"], 2)
        self.assertEqual(tx["outputs"][0]["amount_sats"], 99_000)
        amount, spk = witness_utxo_value(psbt.inputs[0])
        self.assertEqual((amount, len(spk)), (100_000, 34))
        self.assertEqual(meta["psbt_hex"], raw.hex())

        intent = MigrationIntent(
            intent_id=bytes.fromhex(meta["experimental_keys"]["1"]),
            source=SourceUTXO(tx["inputs"][0]["txid"], 2,
                              100_000, "p2tr"),
            destination=Destination(tx["outputs"][0]["script_pubkey"], 99_000,
                                    POLICY_PQ, "SLH-DSA-128s", 1),
            fee_sats=1_000,
            context=ChainContext("mainnet", bytes.fromhex(MAINNET_GENESIS), 900_000),
            expires_at_height=900_100,
        )
        derived = mse_inputs_from_psbt(raw, intent)
        self.assertTrue(derived["signed_destination_matches"])
        self.assertEqual(derived["fee_sats"], 1_000)
        self.assertEqual(derived["destination_commitment"],
                         canonical_destination_commitment(intent.destination).hex())
        # Feed Layer-0 derived inputs into the published negative-vector predicate shape.
        res = MSEValidator().evaluate(intent, make_authorizations(intent))
        self.assertTrue(res.passed)

    def test_destination_substitution_in_psbt_is_rejected(self):
        raw, meta = make_worked_example()
        psbt = parse_psbt(raw)
        tx = parse_unsigned_tx(psbt.global_map.get(bytes([GLOBAL_UNSIGNED_TX])))
        # Attacker swaps destination scriptPubKey in the unsigned transaction.
        tx["outputs"][0]["script_pubkey"] = b"\x51\x20" + b"\xaa" * 32
        evil_tx = serialize_unsigned_tx(tx["version"], tx["inputs"], tx["outputs"])
        psbt.global_map.set(bytes([GLOBAL_UNSIGNED_TX]), evil_tx)
        intent = MigrationIntent(
            intent_id=bytes.fromhex(meta["experimental_keys"]["1"]),
            source=SourceUTXO(tx["inputs"][0]["txid"], 2, 100_000, "p2tr"),
            destination=Destination(b"\x51\x20" + b"\x00" * 32, 99_000,
                                    POLICY_PQ, "SLH-DSA-128s", 1),
            fee_sats=1_000,
            context=ChainContext("mainnet", bytes.fromhex(MAINNET_GENESIS), 900_000),
            expires_at_height=900_100,
        )
        derived = mse_inputs_from_psbt(psbt.serialize(), intent)
        self.assertFalse(derived["signed_destination_matches"])

    def test_experimental_key_extraction_and_foreign_namespace_ignored(self):
        raw, meta = make_worked_example()
        keys = extract_experimental_keys(raw)
        self.assertEqual(keys[9].hex(), meta["qmr_hash_hex"])
        psbt = parse_psbt(raw)
        psbt.global_map.pairs.append(
            (proprietary_key(b"OTHER-WALLET", 1), b"\xde\xad"))
        self.assertEqual(extract_experimental_keys(psbt.serialize()), keys)

    def test_strict_psbt_rejects_malformed_inputs(self):
        raw, _ = make_worked_example()
        with self.assertRaises(ValueError):
            parse_psbt(b"XXXX" + raw[5:])
        with self.assertRaises(ValueError):
            parse_psbt(raw + b"\x00")
        truncated = raw[:-5]
        with self.assertRaises(ValueError):
            parse_psbt(truncated)
        # Duplicate key in global map.
        psbt = parse_psbt(raw)
        psbt.global_map.pairs.append(psbt.global_map.pairs[0])
        with self.assertRaises(ValueError):
            parse_psbt(psbt.serialize())
        # Missing PSBT_GLOBAL_UNSIGNED_TX.
        empty = PSBT(global_map=PSBTMap([(bytes([0xFB]), struct.pack("<I", 2))]))
        with self.assertRaises(ValueError):
            parse_psbt(empty.serialize())


class TestVectorIntegrity(unittest.TestCase):
    def test_published_vectors_unchanged(self):
        doc = json.loads((ROOT / "test-vectors" / "vectors.json").read_text())
        self.assertEqual(verify_vectors_data(doc), [])
        self.assertEqual(doc["valid_migration"]["qmr_hash_hex"],
                         "e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70")

    def test_psbt_example_matches_generator(self):
        doc = json.loads((ROOT / "test-vectors" / "psbt-example.json").read_text())
        _, meta = make_worked_example()
        self.assertEqual(doc["psbt_hex"], meta["psbt_hex"])
        self.assertEqual(doc["qmr_hash_hex"], meta["qmr_hash_hex"])
        self.assertEqual(doc["layer0_derived_inputs"]["signed_destination_matches"], True)


if __name__ == "__main__":
    unittest.main()
