"""Adversarial test suite for MSE-1 / QMR / lifecycle.

Run:  python3 -m unittest test_qmigrate -v
Every security claim in the paper maps to a test here (see audits/).
"""
import hashlib
import unittest
from dataclasses import replace

from qmigrate.mse import (
    MAINNET_GENESIS, MAINNET_GENESIS_DISPLAY, POLICY_CLASSICAL, POLICY_HYBRID, POLICY_PQ,
    ChainContext, Destination, MigrationIntent, MSEValidator, SourceUTXO,
    SignerAttestation, StatefulSignerState, State, StateMachine, build_receipt,
    canonical_destination_commitment, evaluate_attestation_sequence,
    make_authorizations,
)

MAIN = bytes.fromhex(MAINNET_GENESIS)
REGTEST = hashlib.sha256(b"qmigrate-sim-regtest-genesis").digest()
CTX = ChainContext("mainnet", MAIN, 900_000)
SRC = SourceUTXO(hashlib.sha256(b"src-tx").digest(), 1, 100_000, "p2tr")
DST_PQ = Destination(b"\x51\x20" + hashlib.sha256(b"pq-spk").digest(),
                     99_000, POLICY_PQ, "SLH-DSA-128s", 1)
DST_HY = Destination(b"\x51\x20" + hashlib.sha256(b"hy-spk").digest(),
                     99_000, POLICY_HYBRID, "SHRINCS", 1)


def intent(dst=DST_PQ, iid=b"\x01" * 32, src=SRC, signer_state=None, evidence=None):
    return MigrationIntent(
        intent_id=iid, source=src, destination=dst, fee_sats=1_000,
        context=CTX, expires_at_height=900_100,
        classical_secret=b"classical-sim-secret",
        pq_secret=b"pq-sim-secret",
        signer_state=signer_state,
        evidence_extra=evidence or {},
    )


def sf(counter=0, last=-1, budget=1 << 32, restored=False, path="compact"):
    return StatefulSignerState(counter, last, budget, restored, path)


class TestMSE(unittest.TestCase):
    def test_valid_pq_migration_passes(self):
        it = intent()
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertTrue(r.passed, r.errors)

    def test_valid_hybrid_passes(self):
        it = intent(DST_HY, b"\x02" * 32,
                    signer_state=sf(counter=5, last=4))
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertTrue(r.passed, r.errors)

    def test_destination_substitution_rejected(self):
        """Malicious coordinator swaps destination after signing."""
        it = intent()
        evil = Destination(b"\x51\x20" + hashlib.sha256(b"evil").digest(),
                           99_000, POLICY_PQ, "SLH-DSA-128s", 1)
        auth = make_authorizations(it, dest_override=evil)
        # Validator is given the *intended* destination plus what was signed.
        auth_evil = make_authorizations(intent(evil), dest_override=evil)
        r = MSEValidator().evaluate(it, auth_evil, signed_destination=evil)
        self.assertFalse(r.passed)
        self.assertIn("MSE-ERR-BIND-01", r.codes())

    def test_downgrade_pq_to_classical_rejected(self):
        src = replace(SRC, policy=POLICY_PQ)
        dst = Destination(DST_PQ.script_pubkey, 99_000,
                          POLICY_CLASSICAL, "SLH-DSA-128s", 1)
        it = intent(dst, b"\x03" * 32, src=src)
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertIn("MSE-ERR-POL-01", r.codes())

    def test_hybrid_missing_pq_signature_rejected(self):
        it = intent(DST_HY, b"\x04" * 32, signer_state=sf(counter=1, last=0))
        auth = make_authorizations(it, sign_pq=False)
        r = MSEValidator().evaluate(it, auth)
        self.assertIn("MSE-ERR-POL-02", r.codes())

    def test_unknown_algorithm_fails_closed(self):
        dst = replace(DST_PQ, algo_id="TOTALLY-MADE-UP-SIG")
        it = intent(dst, b"\x05" * 32)
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertIn("MSE-ERR-ALG-01", r.codes())

    def test_old_algorithm_version_rejected(self):
        dst = replace(DST_PQ, algo_version=0)
        it = intent(dst, b"\x06" * 32)
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertIn("MSE-ERR-ALG-02", r.codes())

    def test_replay_rejected(self):
        v = MSEValidator()
        it = intent(iid=b"\x07" * 32)
        self.assertTrue(v.evaluate(it, make_authorizations(it)).passed)
        r2 = v.evaluate(it, make_authorizations(it))
        self.assertIn("MSE-ERR-RPL-01", r2.codes())

    def test_cross_network_receipt_rejected(self):
        it = intent()
        reg = replace(it, context=ChainContext("regtest", REGTEST, 100))
        # receipt built for mainnet intent audited against regtest genesis
        r = MSEValidator().evaluate_on_chain(it, make_authorizations(it), REGTEST)
        self.assertFalse(r.passed)
        self.assertIn("MSE-ERR-RPL-03", r.codes())
        _ = reg

    def test_expired_intent_rejected(self):
        it = intent(iid=b"\x08" * 32)
        it = replace(it, context=ChainContext("mainnet", MAIN, 900_500))
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertIn("MSE-ERR-RPL-02", r.codes())

    def test_stateful_rollback_rejected(self):
        it = intent(DST_HY, b"\x09" * 32,
                    signer_state=sf(counter=4, last=4))
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertIn("MSE-ERR-STF-01", r.codes())

    def test_stateful_budget_exhausted_rejected(self):
        it = intent(DST_HY, b"\x0a" * 32,
                    signer_state=sf(counter=100, last=99, budget=100))
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertIn("MSE-ERR-STF-02", r.codes())

    def test_restored_device_must_use_fallback(self):
        bad = intent(DST_HY, b"\x0b" * 32,
                     signer_state=sf(counter=7, last=6, restored=True, path="compact"))
        r = MSEValidator().evaluate(bad, make_authorizations(bad))
        self.assertIn("MSE-ERR-STF-03", r.codes())
        ok = intent(DST_HY, b"\x0c" * 32,
                    signer_state=sf(counter=7, last=6, restored=True, path="fallback"))
        r2 = MSEValidator().evaluate(ok, make_authorizations(ok))
        self.assertTrue(r2.passed, r2.errors)

    def test_hybrid_to_pq_is_explicit_policy_change_not_monotonic(self):
        """hunterinvariants Q2: HYBRID_AND -> PQ_ONLY drops the classical
        co-requirement (protection if the PQ scheme fails), so it is an
        explicit policy change under a stated threat model - not monotonic."""
        src_hy = replace(SRC, policy=POLICY_HYBRID)
        plain = intent(DST_PQ, b"\x10" * 32, src=src_hy)
        r = MSEValidator().evaluate(plain, make_authorizations(plain))
        self.assertIn("MSE-ERR-POL-03", r.codes())
        flag_only = replace(plain, intent_id=b"\x11" * 32, explicit_policy_change=True)
        r2 = MSEValidator().evaluate(flag_only, make_authorizations(flag_only))
        self.assertIn("MSE-ERR-POL-03", r2.codes())  # threat model still required
        explicit = replace(plain, intent_id=b"\x12" * 32, explicit_policy_change=True,
                           policy_change_threat_model="PQ scheme trusted; classical co-requirement intentionally dropped")
        r3 = MSEValidator().evaluate(explicit, make_authorizations(explicit))
        self.assertTrue(r3.passed, r3.errors)

    def test_stateful_reservation_before_release_required(self):
        """Power-loss case (hunterinvariants Q3): the counter must be
        durably reserved BEFORE the signature is released."""
        st = replace(sf(counter=3, last=2), reserved_before_release=False)
        bad = intent(DST_HY, b"\x13" * 32, signer_state=st)
        r = MSEValidator().evaluate(bad, make_authorizations(bad))
        self.assertIn("MSE-ERR-STF-04", r.codes())

    def test_stateful_sibling_restored_device_must_fallback(self):
        """Two devices restored from the same backup (hunterinvariants Q3):
        uniqueness cannot be established, so compact path is unsafe."""
        st = replace(sf(counter=3, last=2), sibling_restored=True)
        bad = intent(DST_HY, b"\x14" * 32, signer_state=st)
        r = MSEValidator().evaluate(bad, make_authorizations(bad))
        self.assertIn("MSE-ERR-STF-05", r.codes())
        ok_st = replace(sf(counter=3, last=2, path="fallback"), sibling_restored=True)
        ok = intent(DST_HY, b"\x15" * 32, signer_state=ok_st)
        r2 = MSEValidator().evaluate(ok, make_authorizations(ok))
        self.assertTrue(r2.passed, r2.errors)

    def test_secret_in_evidence_rejected(self):
        """MSE forbids seed/key material in receipts — by construction."""
        it = intent(iid=b"\x0d" * 32, evidence={"seed_phrase": "abandon ..."})
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertIn("MSE-ERR-LEAK-01", r.codes())

    def test_amount_exceeding_source_rejected(self):
        dst = replace(DST_PQ, amount_sats=200_000)
        it = intent(dst, b"\x0e" * 32)
        r = MSEValidator().evaluate(it, make_authorizations(it))
        self.assertIn("MSE-ERR-AMT-01", r.codes())

    def test_unsigned_source_rejected(self):
        it = intent(iid=b"\x0f" * 32)
        r = MSEValidator().evaluate(it, make_authorizations(it, sign_classical=False))
        self.assertFalse(r.passed)
        self.assertIn("MSE-ERR-OWN-01", r.codes())


class TestQMR(unittest.TestCase):
    def test_receipt_deterministic_and_verifies(self):
        it = intent()
        rcpt = build_receipt(it, hashlib.sha256(b"mig-tx").digest(), 900_001, hashlib.sha256(b"confirm-block-A").digest())
        again = build_receipt(it, hashlib.sha256(b"mig-tx").digest(), 900_001, hashlib.sha256(b"confirm-block-A").digest())
        self.assertEqual(rcpt.qmr_hash(), again.qmr_hash())
        self.assertTrue(rcpt.verify(rcpt.qmr_hash()))
        self.assertEqual(len(rcpt.qmr_hash()), 32)

    def test_receipt_binds_destination_and_chain(self):
        it = intent()
        rcpt = build_receipt(it, hashlib.sha256(b"mig-tx").digest(), 900_001, hashlib.sha256(b"confirm-block-A").digest())
        other = intent(replace(DST_PQ, amount_sats=98_000))
        self.assertNotEqual(rcpt.destination_commitment,
                            canonical_destination_commitment(other.destination))
        reg = replace(it, context=ChainContext("regtest", REGTEST, 10))
        self.assertNotEqual(
            build_receipt(reg, hashlib.sha256(b"mig-tx").digest(), 11, hashlib.sha256(b"confirm-block-A").digest()).qmr_hash(),
            rcpt.qmr_hash())

    def test_receipt_tamper_detected(self):
        it = intent()
        rcpt = build_receipt(it, hashlib.sha256(b"mig-tx").digest(), 900_001, hashlib.sha256(b"confirm-block-A").digest())
        tampered = replace(rcpt, block_height=900_002)
        self.assertFalse(tampered.verify(rcpt.qmr_hash()))

    def test_genesis_hash_internal_byte_order(self):
        """All QMR hash fields use INTERNAL byte order; RPC display hex
        (getblockhash) must be reversed byte-wise (hunterinvariants)."""
        self.assertEqual(bytes.fromhex(MAINNET_GENESIS),
                         bytes.fromhex(MAINNET_GENESIS_DISPLAY)[::-1])
        self.assertNotEqual(MAINNET_GENESIS, MAINNET_GENESIS_DISPLAY)

    def test_receipt_rejects_v1(self):
        """A verifier must reject any version other than 2: a QMR1-domain
        hash must not verify a v2 receipt (hunterinvariants)."""
        it = intent()
        rcpt = build_receipt(it, hashlib.sha256(b"mig-tx").digest(), 900_001,
                             hashlib.sha256(b"confirm-block-A").digest())
        v1_hash = hashlib.sha256(b"QMR1" + rcpt.canonical_encode()).digest()
        self.assertFalse(rcpt.verify(v1_hash))
        self.assertFalse(replace(rcpt, version=1).verify(rcpt.qmr_hash()))
        self.assertTrue(rcpt.verify(rcpt.qmr_hash()))

    def test_receipt_binds_confirming_block(self):
        """Reorg feedback (hunterinvariants): the observed confirming block
        hash is covered by QMRHash, so an auditor can tell which block the
        wallet saw and check whether it is still on the active chain."""
        it = intent()
        a = build_receipt(it, hashlib.sha256(b"mig-tx").digest(), 900_001,
                          hashlib.sha256(b"confirm-block-A").digest())
        b = build_receipt(it, hashlib.sha256(b"mig-tx").digest(), 900_001,
                          hashlib.sha256(b"confirm-block-B").digest())
        self.assertNotEqual(a.qmr_hash(), b.qmr_hash())  # same height, different block
        tampered = replace(a, confirm_block_hash=hashlib.sha256(b"confirm-block-B").digest())
        self.assertFalse(tampered.verify(a.qmr_hash()))
        self.assertEqual(a.version, 2)


class TestLifecycle(unittest.TestCase):
    def test_happy_path(self):
        sm = StateMachine()
        for ev in ["prepare", "authorize_ok", "broadcast", "confirmed",
                   "verify_ok", "reconcile_ok"]:
            sm.fire(ev)
        self.assertEqual(sm.state, State.RECONCILED)

    def test_broadcast_is_not_confirmed(self):
        sm = StateMachine()
        sm.fire("prepare"); sm.fire("authorize_ok"); sm.fire("broadcast")
        with self.assertRaises(ValueError):
            sm.fire("reconcile_ok")   # skipping CONFIRMED/VERIFIED is illegal
        with self.assertRaises(ValueError):
            sm.fire("verify_ok")

    def test_unknown_is_reachable_and_recoverable(self):
        sm = StateMachine()
        sm.fire("prepare"); sm.fire("authorize_ok"); sm.fire("broadcast")
        sm.fire("unconfirmed_timeout")
        self.assertEqual(sm.state, State.UNKNOWN)
        sm.fire("confirmed")
        self.assertEqual(sm.state, State.CONFIRMED)

    def test_competing_spend_conflicts(self):
        sm = StateMachine()
        sm.fire("prepare"); sm.fire("authorize_ok"); sm.fire("broadcast")
        sm.fire("competing_spend")
        self.assertEqual(sm.state, State.CONFLICTED)
        self.assertFalse(sm.can("confirm"))

    def _reconciled(self):
        sm = StateMachine()
        for ev in ["prepare", "authorize_ok", "broadcast", "confirmed",
                   "verify_ok", "reconcile_ok"]:
            sm.fire(ev)
        assert sm.state is State.RECONCILED
        return sm

    def test_reorg_after_reconciled_withdraws_to_unknown_and_reconciles_again(self):
        """hunterinvariants' case: block A confirms, wallet RECONCILED, then
        a reorg replaces A with B (no tx). Completion must be withdrawn to
        UNKNOWN, and later re-confirmation must re-verify/re-reconcile."""
        sm = self._reconciled()
        sm.fire("reorg_orphaned")
        self.assertEqual(sm.state, State.UNKNOWN)
        sm.fire("confirmed"); sm.fire("verify_ok"); sm.fire("reconcile_ok")
        self.assertEqual(sm.state, State.RECONCILED)

    def test_reorg_competing_spend_conflicts_from_verified(self):
        sm = StateMachine()
        for ev in ["prepare", "authorize_ok", "broadcast", "confirmed", "verify_ok"]:
            sm.fire(ev)
        sm.fire("reorg_competing_confirmed")
        self.assertEqual(sm.state, State.CONFLICTED)

    def test_reorg_replaced_with_tx_then_rereconciles(self):
        """Replacement block B at the same height DOES contain the migration:
        the A-receipt is stale (0x0B changed), so withdraw to UNKNOWN and
        re-verify/re-reconcile with a fresh receipt bound to B."""
        sm = self._reconciled()
        sm.fire("reorg_replaced_with_tx")
        self.assertEqual(sm.state, State.UNKNOWN)
        sm.fire("confirmed"); sm.fire("verify_ok"); sm.fire("reconcile_ok")
        self.assertEqual(sm.state, State.RECONCILED)

    def test_reorg_from_confirmed_goes_unknown(self):
        sm = StateMachine()
        for ev in ["prepare", "authorize_ok", "broadcast", "confirmed"]:
            sm.fire(ev)
        sm.fire("reorg_orphaned")
        self.assertEqual(sm.state, State.UNKNOWN)


class TestAttestation(unittest.TestCase):
    def _att(self, dev=b"A" * 32, counter=1, last=0, restored=False,
             sibling=False, reserved=True, path="compact"):
        return SignerAttestation(dev, counter, last, restored, sibling,
                                 reserved, path, "SHRINCS")

    def test_valid_sequence_passes(self):
        atts = [self._att(counter=1, last=0), self._att(counter=2, last=1),
                self._att(counter=3, last=2, path="fallback")]
        self.assertEqual(evaluate_attestation_sequence(atts), [])
        self.assertEqual(len(self._att().attestation_hash()), 32)

    def test_rollback_and_clone_detected(self):
        # per-device sequence rollback
        seq = [self._att(counter=5, last=4), self._att(counter=3, last=5)]
        self.assertIn("MSE-ERR-ATT-06", evaluate_attestation_sequence(seq))
        # same counter from two different devices = clone/restore reuse
        clone = [self._att(dev=b"A" * 32, counter=7, last=6),
                 self._att(dev=b"B" * 32, counter=7, last=6)]
        self.assertIn("MSE-ERR-ATT-05", evaluate_attestation_sequence(clone))
        # rollback inside a single attestation
        self.assertIn("MSE-ERR-ATT-01",
                      evaluate_attestation_sequence([self._att(counter=2, last=2)]))

    def test_compact_guards(self):
        self.assertIn("MSE-ERR-ATT-03", evaluate_attestation_sequence(
            [self._att(reserved=False)]))
        self.assertIn("MSE-ERR-ATT-04", evaluate_attestation_sequence(
            [self._att(sibling=True)]))
        self.assertIn("MSE-ERR-ATT-02", evaluate_attestation_sequence(
            [self._att(restored=True)]))
        # stateless fallback is exempt from the compact-only guards
        ok = self._att(restored=True, sibling=True, reserved=False, path="fallback")
        self.assertEqual(evaluate_attestation_sequence([ok]), [])


class TestStandaloneVerifier(unittest.TestCase):
    """prototype/verifier.py imports nothing from qmigrate/: an independent
    auditor code path reproducing the vectors (hunterinvariants Q4)."""

    def _load(self):
        import importlib.util
        import pathlib
        spec = importlib.util.spec_from_file_location(
            "qmigrate_verifier", pathlib.Path(__file__).parent / "verifier.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def _vectors(self):
        import json
        import pathlib
        p = pathlib.Path(__file__).parent.parent / "test-vectors" / "vectors.json"
        return json.loads(p.read_text())

    def test_verifier_matches_published_vectors(self):
        mod = self._load()
        self.assertEqual(mod.verify_vectors_data(self._vectors()), [])

    def test_verifier_rejects_tampered_vectors(self):
        import copy
        mod = self._load()
        bad = copy.deepcopy(self._vectors())
        bad["valid_migration"]["qmr_hash_hex"] = "00" * 32
        self.assertTrue(mod.verify_vectors_data(bad))
        bad2 = copy.deepcopy(self._vectors())
        bad2["valid_migration"]["genesis_hash_rpc_display"] = \
            bad2["valid_migration"]["genesis_hash"]  # wrong order claim
        self.assertTrue(mod.verify_vectors_data(bad2))


if __name__ == "__main__":
    unittest.main(verbosity=2)
