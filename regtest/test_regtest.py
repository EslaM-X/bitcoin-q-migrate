"""Regtest integration tests (real bitcoind) + offline fixture self-tests.

The `TestRealRegtest` class is SKIPPED when `bitcoind`/`bitcoin-cli` are absent
(on PATH or via BITCOIND / BITCOINCLI env vars). It is NEVER faked: a pass from
`TestRealRegtest` means an actual Bitcoin Core node executed the scenario.

`TestOfflineFixtures` runs without Bitcoin Core and only checks byte-order and
lifecycle-vector arithmetic; it is explicitly labelled as fixture-based.
"""
from __future__ import annotations

import os
import shutil
import unittest
from pathlib import Path

from harness import BitcoinNode, run_regtest_scenario, to_display, to_internal

ROOT = Path(__file__).resolve().parent.parent


def _have_bitcoind() -> bool:
    return bool(os.environ.get("BITCOIND") or shutil.which("bitcoind")) and bool(
        os.environ.get("BITCOINCLI") or shutil.which("bitcoin-cli"))


@unittest.skipUnless(_have_bitcoind(), "real bitcoind/bitcoin-cli not installed")
class TestRealRegtest(unittest.TestCase):
    def test_migration_reorg_fresh_receipt_and_competing_spend(self):
        node = BitcoinNode.from_env()
        with node:
            report = run_regtest_scenario(node)
        self.assertEqual(report["network"], "regtest")
        self.assertEqual(len(report["genesis_internal"]), 64)
        self.assertEqual(report["genesis_rpc_display"],
                         to_display(bytes.fromhex(report["genesis_internal"])))
        self.assertTrue(report["audit_a"]["ok"])
        self.assertFalse(report["audit_after_orphan"]["ok"])
        self.assertTrue(report["audit_b"]["ok"])
        self.assertNotEqual(report["qmr_a_hash"], report["qmr_b_hash"])
        self.assertFalse(report["audit_after_competing"]["ok"])
        self.assertEqual(report["final_state"], "CONFLICTED")
        history = report["lifecycle_history"]
        self.assertIn("reorg_orphaned -> UNKNOWN", history)
        # After orphaning, the migration tx was re-confirmed in replacement block B
        # (fresh receipt) and reconciled again.
        self.assertIn("confirmed -> CONFIRMED", history[history.index("reorg_orphaned -> UNKNOWN"):])
        self.assertIn("reconcile_ok -> RECONCILED", history)
        self.assertIn("reorg_competing_confirmed -> CONFLICTED", history)


class TestOfflineFixtures(unittest.TestCase):
    """Fixture-based checks only — NOT a substitute for TestRealRegtest."""

    def test_byte_order_roundtrip(self):
        import json
        doc = json.loads((ROOT / "test-vectors" / "vectors.json").read_text())
        v = doc["valid_migration"]
        # Published vector stores internal-order hashes; _rpc_display is the
        # exact byte reversal (what getblockhash returns).
        self.assertEqual(to_internal(v["genesis_hash_rpc_display"]).hex(),
                         v["genesis_hash"])
        self.assertEqual(to_display(bytes.fromhex(v["genesis_hash"])),
                         v["genesis_hash_rpc_display"])
        self.assertNotEqual(v["genesis_hash"], v["genesis_hash_rpc_display"])
        # Confirming block hash follows the same rule.
        conf_internal = bytes.fromhex(v["confirming_block_hash"])
        conf_display = to_display(conf_internal)
        self.assertEqual(to_internal(conf_display).hex(), v["confirming_block_hash"])
        self.assertNotEqual(conf_display, v["confirming_block_hash"])
        # If the vector publishes a display field, it must match byte reversal.
        if "confirm_block_hash_rpc_display" in v:
            self.assertEqual(v["confirm_block_hash_rpc_display"], conf_display)

    def test_negative_lifecycle_fixture(self):
        import json
        doc = json.loads((ROOT / "test-vectors" / "negative.json").read_text())
        cases = {c["id"]: c for c in doc["lifecycle_cases"]}
        self.assertEqual(cases["LC-02-reorg-orphaned-after-reconciled"]["expected_state"],
                         "UNKNOWN")
        self.assertEqual(cases["LC-03-reorg-competing-after-reconciled"]["expected_state"],
                         "CONFLICTED")
        self.assertEqual(cases["LC-04-reorg-replaced-with-tx-then-reconcile"]["expected_state"],
                         "RECONCILED")
        self.assertTrue(cases["LC-05-illegal-skip-confirmation"]["expected_illegal"])


if __name__ == "__main__":
    unittest.main()
