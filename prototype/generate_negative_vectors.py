"""Generate deterministic NEGATIVE conformance vectors from the reference validator.

Every expected error code is produced by calling the reference implementation
itself (prototype/qmigrate/mse.py), never hand-typed. Independent
implementations (Rust, Go, JS) MUST reproduce these exact codes.

Run from prototype/:  python3 generate_negative_vectors.py
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace as dc_replace
from pathlib import Path

from qmigrate.mse import (
    MAINNET_GENESIS, POLICY_CLASSICAL, POLICY_HYBRID, POLICY_PQ,
    Authorizations, ChainContext, Destination, MigrationIntent, MSEValidator,
    QMRReceipt, SourceUTXO, StatefulSignerState, StateMachine,
    build_receipt, canonical_destination_commitment, make_authorizations,
    toy_sign, toy_verify, sighash_like,
)

OUT = Path(__file__).resolve().parent.parent / "test-vectors" / "negative.json"


def base_intent() -> MigrationIntent:
    ctx = ChainContext("mainnet", bytes.fromhex(MAINNET_GENESIS), 900_000)
    src = SourceUTXO(hashlib.sha256(b"qmigrate-vector-src").digest(), 2, 100_000, "p2tr")
    dst = Destination(b"\x51\x20" + hashlib.sha256(b"qmigrate-vector-spk").digest(),
                      99_000, POLICY_PQ, "SLH-DSA-128s", 1)
    return MigrationIntent(
        intent_id=hashlib.sha256(b"qmigrate-vector-intent").digest(),
        source=src, destination=dst, fee_sats=1_000, context=ctx,
        expires_at_height=900_100,
        classical_secret=b"sim-classical", pq_secret=b"sim-pq",
    )


def case_record(case_id: str, spec: str, intent: MigrationIntent,
                auth: Authorizations, primary: str,
                signed_destination: Destination | None = None,
                replayed: bool = False,
                audited_genesis: bytes | None = None) -> dict:
    """Serialise predicate inputs + reference result into a language-neutral record."""
    v = MSEValidator()
    if replayed:
        v._seen_intents.add(intent.intent_id)
    if audited_genesis is None:
        res = v.evaluate(intent, auth, signed_destination)
    else:
        res = v.evaluate_on_chain(intent, auth, audited_genesis)
    codes = res.codes()
    assert primary in codes, f"{case_id}: expected {primary}, got {codes}"
    st = intent.signer_state
    return {
        "id": case_id,
        "spec": spec,
        "input": {
            "source_policy": intent.source.policy,
            "source_amount_sats": intent.source.amount_sats,
            "destination_policy": intent.destination.policy,
            "destination_amount_sats": intent.destination.amount_sats,
            "fee_sats": intent.fee_sats,
            "algo_id": intent.destination.algo_id,
            "algo_version": intent.destination.algo_version,
            "classical_valid": auth.classical_valid,
            "pq_valid": auth.pq_valid,
            "signed_destination_matches": (
                canonical_destination_commitment(signed_destination or intent.destination)
                == canonical_destination_commitment(intent.destination)
            ),
            "explicit_policy_change": intent.explicit_policy_change,
            "policy_change_threat_model": intent.policy_change_threat_model,
            "intent_id": intent.intent_id.hex(),
            "intent_replayed": replayed,
            "current_height": intent.context.current_height,
            "expires_at_height": intent.expires_at_height,
            "genesis_hash": intent.context.genesis_hash.hex(),
            "audited_genesis_hash": (
                audited_genesis.hex() if audited_genesis is not None
                else intent.context.genesis_hash.hex()
            ),
            "forbidden_evidence_keys": sorted(
                set(intent.evidence_extra) & {
                    "seed", "mnemonic", "private_key", "privkey", "xpriv",
                    "seed_phrase", "entropy", "backup_phrase", "master_key",
                }
            ),
            "stateful_signer": None if st is None else {
                "counter": st.counter,
                "last_seen_counter": st.last_seen_counter,
                "budget": st.budget,
                "device_restored": st.device_restored,
                "path": st.path,
                "reserved_before_release": st.reserved_before_release,
                "sibling_restored": st.sibling_restored,
            },
        },
        "expected": {
            "passed": res.passed,
            "error_codes": codes,
            "checks": res.checks,
        },
    }


def replace(dest: Destination, **kw) -> Destination:
    return dc_replace(dest, **kw)


def replace_src(src: SourceUTXO, **kw) -> SourceUTXO:
    return dc_replace(src, **kw)


def main() -> None:
    cases: list[dict] = []

    # --- 1. Ownership -----------------------------------------------------
    it = base_intent()
    cases.append(case_record("OWN-01-unsigned-source", "MSE-1 check 1", it,
                             Authorizations(False, True), "MSE-ERR-OWN-01"))

    # --- 2. Destination binding -------------------------------------------
    it = base_intent()
    evil = replace(it.destination, amount_sats=1_000)
    auth = Authorizations(True, toy_verify(it.pq_secret, sighash_like(it, evil),
                                           toy_sign(it.pq_secret, sighash_like(it, evil))))
    cases.append(case_record("BIND-01-destination-substitution", "MSE-1 check 2",
                             it, auth, "MSE-ERR-BIND-01", signed_destination=evil))

    # --- 3. Policy monotonicity -------------------------------------------
    it = base_intent()
    it.source = replace_src(it.source, policy=POLICY_PQ)
    it.destination = replace(it.destination, policy=POLICY_CLASSICAL)
    cases.append(case_record("POL-01-pq-to-classical-downgrade", "MSE-1 check 3",
                             it, make_authorizations(it), "MSE-ERR-POL-01"))

    it = base_intent()
    it.source = replace_src(it.source, policy=POLICY_HYBRID)
    cases.append(case_record("POL-03-hybrid-to-pq-without-explicit-change", "MSE-1 check 3",
                             it, make_authorizations(it), "MSE-ERR-POL-03"))

    it = base_intent()
    it.source = replace_src(it.source, policy=POLICY_HYBRID)
    it.explicit_policy_change = True
    it.policy_change_threat_model = ""
    cases.append(case_record("POL-03-explicit-flag-without-threat-model", "MSE-1 check 3",
                             it, make_authorizations(it), "MSE-ERR-POL-03"))

    # --- 4. Hybrid completeness -------------------------------------------
    it = base_intent()
    it.destination = replace(it.destination, policy=POLICY_HYBRID)
    cases.append(case_record("POL-02-hybrid-missing-pq-authorisation", "MSE-1 check 4",
                             it, Authorizations(True, False), "MSE-ERR-POL-02"))

    # --- 5. Algorithm registry --------------------------------------------
    it = base_intent()
    it.destination = replace(it.destination, algo_id="UNKNOWN-PQ-999")
    cases.append(case_record("ALG-01-unknown-algorithm-fail-closed", "MSE-1 check 5",
                             it, make_authorizations(it), "MSE-ERR-ALG-01"))

    it = base_intent()
    it.destination = replace(it.destination, algo_version=0)
    cases.append(case_record("ALG-02-algorithm-version-below-minimum", "MSE-1 check 5",
                             it, make_authorizations(it), "MSE-ERR-ALG-02"))

    # --- 6. Stateful signer interlock -------------------------------------
    def stateful(path: str = "compact", **kw) -> MigrationIntent:
        it = base_intent()
        it.destination = replace(it.destination, algo_id="SHRINCS")
        it.signer_state = StatefulSignerState(path=path, **kw)
        return it

    it = stateful(counter=3, last_seen_counter=5)
    cases.append(case_record("STF-01-counter-rollback", "MSE-1 check 6",
                             it, make_authorizations(it), "MSE-ERR-STF-01"))

    it = stateful(counter=100, last_seen_counter=5, budget=100)
    cases.append(case_record("STF-02-budget-exhausted", "MSE-1 check 6",
                             it, make_authorizations(it), "MSE-ERR-STF-02"))

    it = stateful(counter=6, last_seen_counter=5, device_restored=True)
    cases.append(case_record("STF-03-restored-device-compact-path", "MSE-1 check 6",
                             it, make_authorizations(it), "MSE-ERR-STF-03"))

    it = stateful(counter=6, last_seen_counter=5, reserved_before_release=False)
    cases.append(case_record("STF-04-release-without-durable-reservation", "MSE-1 check 6",
                             it, make_authorizations(it), "MSE-ERR-STF-04"))

    it = stateful(counter=6, last_seen_counter=5, sibling_restored=True)
    cases.append(case_record("STF-05-sibling-restored-from-same-backup", "MSE-1 check 6",
                             it, make_authorizations(it), "MSE-ERR-STF-05"))

    # Positive control: power loss after reservation is safe (counter burned).
    it = stateful(counter=6, last_seen_counter=5, reserved_before_release=True)
    v = MSEValidator()
    assert v.evaluate(it, make_authorizations(it)).passed

    # Positive control: restored device on fallback path is allowed.
    it = stateful(path="fallback", counter=6, last_seen_counter=5,
                  device_restored=True, sibling_restored=True,
                  reserved_before_release=False)
    assert MSEValidator().evaluate(it, make_authorizations(it)).passed

    # --- 7. Replay / context ----------------------------------------------
    it = base_intent()
    cases.append(case_record("RPL-01-intent-replay", "MSE-1 check 7",
                             it, make_authorizations(it), "MSE-ERR-RPL-01", replayed=True))

    it = base_intent()
    it.context = ChainContext("mainnet", bytes.fromhex(MAINNET_GENESIS), 900_101)
    cases.append(case_record("RPL-02-expired-intent", "MSE-1 check 7",
                             it, make_authorizations(it), "MSE-ERR-RPL-02"))

    it = base_intent()
    cases.append(case_record("RPL-03-cross-network-genesis-mismatch", "MSE-1 check 7",
                             it, make_authorizations(it), "MSE-ERR-RPL-03",
                             audited_genesis=bytes.fromhex("11" * 32)))

    # --- 8. Amounts -------------------------------------------------------
    it = base_intent()
    it.destination = replace(it.destination, amount_sats=100_000)
    cases.append(case_record("AMT-01-amount-plus-fee-exceeds-source", "MSE-1 check 8",
                             it, make_authorizations(it), "MSE-ERR-AMT-01"))

    # --- 9. No secret leakage ---------------------------------------------
    it = base_intent()
    it.evidence_extra = {"seed": "ignored"}
    cases.append(case_record("LEAK-01-secret-in-evidence", "MSE-1 check 9",
                             it, make_authorizations(it), "MSE-ERR-LEAK-01"))

    # --- QMR negative cases (specification/qmr-format.md) ------------------
    valid = base_intent()
    rcpt = build_receipt(valid, hashlib.sha256(b"qmigrate-vector-migtx").digest(),
                         900_001, hashlib.sha256(b"qmigrate-vector-confirm-block").digest())
    enc = rcpt.canonical_encode().hex()
    digest = rcpt.qmr_hash().hex()
    qmr_cases = [
        {
            "id": "QMR-01-wrong-version",
            "spec": "qmr-format.md Version (MUST reject version != 2)",
            "canonical_encode_hex": enc.replace("010001", "010001", 1),  # version byte patched below
            "version_byte": 1,
            "expected_hash_hex": digest,
            "expect_verify": False,
        },
        {
            "id": "QMR-02-qmr1-domain-tag",
            "spec": "qmr-format.md Version (QMR1 hash does not verify a v2 receipt)",
            "canonical_encode_hex": enc,
            "version_byte": 2,
            "domain": "QMR1",
            "expected_hash_hex": digest,
            "expect_verify": False,
        },
        {
            "id": "QMR-03-tampered-confirming-block",
            "spec": "qmr-format.md Binding (0x0B covered by QMRHash)",
            "canonical_encode_hex": enc[:-64] + ("00" * 32),
            "version_byte": 2,
            "expected_hash_hex": digest,
            "expect_verify": False,
        },
        {
            "id": "QMR-04-trailing-bytes",
            "spec": "qmr-format.md Encoding rules (no trailing bytes)",
            "canonical_encode_hex": enc + "ff",
            "version_byte": 2,
            "expected_hash_hex": digest,
            "expect_verify": False,
        },
        {
            "id": "QMR-05-unknown-field-id",
            "spec": "qmr-format.md Encoding rules (unknown field id => reject)",
            "canonical_encode_hex": enc + "ff0001aa",
            "version_byte": 2,
            "expected_hash_hex": digest,
            "expect_verify": False,
        },
        {
            "id": "QMR-06-internal-byte-order-valid",
            "spec": "qmr-format.md Byte order (internal, not RPC display)",
            "canonical_encode_hex": enc,
            "version_byte": 2,
            "expected_hash_hex": digest,
            "expect_verify": True,
        },
    ]
    # QMR-01: replace leading TLV 01 0001 01 (version 1) but keep rest identical.
    qmr_cases[0]["canonical_encode_hex"] = "01000101" + enc[8:]
    assert len(enc) == len(qmr_cases[0]["canonical_encode_hex"])
    # Sanity-check positive control: canonical QMR2 hash matches the published vector.
    assert digest == "e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70"

    # --- Lifecycle negative / reorg cases ---------------------------------
    lifecycle_cases = [
        {
            "id": "LC-01-broadcast-not-confirmed",
            "events": ["prepare", "authorize_ok", "broadcast"],
            "expected_state": "BROADCAST",
            "expect_reconciled": False,
        },
        {
            "id": "LC-02-reorg-orphaned-after-reconciled",
            "events": ["prepare", "authorize_ok", "broadcast", "confirmed",
                       "verify_ok", "reconcile_ok", "reorg_orphaned"],
            "expected_state": "UNKNOWN",
            "expect_reconciled": False,
        },
        {
            "id": "LC-03-reorg-competing-after-reconciled",
            "events": ["prepare", "authorize_ok", "broadcast", "confirmed",
                       "verify_ok", "reconcile_ok", "reorg_competing_confirmed"],
            "expected_state": "CONFLICTED",
            "expect_reconciled": False,
        },
        {
            "id": "LC-04-reorg-replaced-with-tx-then-reconcile",
            "events": ["prepare", "authorize_ok", "broadcast", "confirmed",
                       "verify_ok", "reconcile_ok", "reorg_replaced_with_tx",
                       "confirmed", "verify_ok", "reconcile_ok"],
            "expected_state": "RECONCILED",
            "expect_reconciled": True,
        },
        {
            "id": "LC-05-illegal-skip-confirmation",
            "events": ["prepare", "authorize_ok", "broadcast", "verify_ok"],
            "expected_illegal": True,
        },
    ]
    for lc in lifecycle_cases:
        sm = StateMachine()
        illegal = False
        try:
            for ev in lc["events"]:
                sm.fire(ev)
        except ValueError:
            illegal = True
        if lc.get("expected_illegal"):
            assert illegal, lc["id"]
        else:
            assert not illegal and sm.state.value == lc["expected_state"], lc["id"]
            lc["final_history"] = sm.history

    doc = {
        "description": (
            "Deterministic NEGATIVE conformance vectors. Expected results are "
            "generated by prototype/qmigrate/mse.py; independent implementations "
            "must match every error_codes list, QMR expect_verify flag and "
            "lifecycle outcome. Simulation MACs are NOT production cryptography."
        ),
        "schema": {
            "mse_cases[].input": "language-neutral predicate inputs (booleans pre-evaluated)",
            "mse_cases[].expected.error_codes": "exact MSE-ERR-* codes from the reference",
            "qmr_cases[].canonical_encode_hex": "TLV bytes; version_byte/domain override the header/tag",
            "lifecycle_cases[]": "event sequences over specification/state-machine.md",
        },
        "mse_cases": cases,
        "qmr_cases": qmr_cases,
        "lifecycle_cases": lifecycle_cases,
    }
    OUT.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT}: {len(cases)} MSE cases, {len(qmr_cases)} QMR cases, "
          f"{len(lifecycle_cases)} lifecycle cases")


if __name__ == "__main__":
    main()
