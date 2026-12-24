//! Integration conformance tests against the published vector files.

use std::path::Path;

use qmverify::conformance::{check_documents, load_json, PUBLISHED_QMR_HASH};
use qmverify::json::Value;
use qmverify::qmr::{decode, verify_receipt, QMRReceipt};
use qmverify::sha256::{digest_pair, from_hex_array, to_hex};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn vectors_doc() -> Value {
    load_json(&root().join("../../test-vectors/vectors.json")).unwrap()
}

fn negative_doc() -> Value {
    load_json(&root().join("../../test-vectors/negative.json")).unwrap()
}

#[test]
fn vectors_and_negative_conformance() {
    let report = check_documents(&vectors_doc(), &negative_doc()).unwrap();
    assert!(report.ok(), "conformance failures: {:?}", report.failures);
    assert!(report.lines.len() >= 50);
}

#[test]
fn all_mse_cases_pass_exactly() {
    let doc = negative_doc();
    let cases = doc.req_array("mse_cases").unwrap();
    assert_eq!(cases.len(), 18);
    for case in cases {
        let input = qmverify::mse::MseInput::from_json(case.req_object("input").unwrap()).unwrap();
        let result = qmverify::mse::evaluate(&input);
        let expected = case.req_object("expected").unwrap();
        let codes: Vec<String> = expected
            .req_array("error_codes")
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            result.error_codes,
            codes,
            "case {}",
            case.req_str("id").unwrap()
        );
        assert_eq!(result.passed, expected.req_bool("passed").unwrap());
    }
}

#[test]
fn all_qmr_cases_match_expect_verify() {
    let doc = negative_doc();
    for case in doc.req_array("qmr_cases").unwrap() {
        let got = verify_receipt(
            case.req_str("canonical_encode_hex").unwrap(),
            case.opt_u64("version_byte").unwrap().map(|v| v as u8),
            case.opt_str("domain").unwrap(),
            case.req_str("expected_hash_hex").unwrap(),
        );
        assert_eq!(
            got,
            case.req_bool("expect_verify").unwrap(),
            "case {}",
            case.req_str("id").unwrap()
        );
    }
}

#[test]
fn all_lifecycle_cases_match() {
    let doc = negative_doc();
    for case in doc.req_array("lifecycle_cases").unwrap() {
        let events: Vec<String> = case
            .req_array("events")
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap().to_string())
            .collect();
        let run = qmverify::lifecycle::run(&events);
        let expect_illegal = case
            .get("expected_illegal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert_eq!(
            run.illegal,
            expect_illegal,
            "case {}",
            case.req_str("id").unwrap()
        );
        if let Some(state) = case.opt_str("expected_state").unwrap() {
            assert_eq!(run.state.as_str(), state);
        }
        if let Some(reconciled) = case.get("expect_reconciled").and_then(Value::as_bool) {
            assert_eq!(
                run.state == qmverify::lifecycle::State::Reconciled,
                reconciled
            );
        }
        if let Some(history) = case.get("final_history") {
            let want: Vec<String> = history
                .as_array()
                .unwrap()
                .iter()
                .map(|h| h.as_str().unwrap().to_string())
                .collect();
            assert_eq!(run.history, want);
        }
    }
}

#[test]
fn qmr1_domain_hash_never_verifies_v2_receipt() {
    let vm = vectors_doc();
    let vm = vm.req_object("valid_migration").unwrap();
    let receipt = decode(
        &qmverify::sha256::from_hex(vm.req_str("qmr_canonical_encode_hex").unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(receipt.version, 2);

    let encoded = receipt.canonical_encode();
    let qmr1_hash = digest_pair(b"QMR1", &encoded);
    let qmr2_hash = digest_pair(b"QMR2", &encoded);
    assert_eq!(to_hex(&qmr2_hash), PUBLISHED_QMR_HASH);
    assert_ne!(qmr1_hash, qmr2_hash);

    // Neither the default domain nor an explicit QMR1 override accepts a QMR1 hash.
    assert!(!receipt.verify(&qmr1_hash, None));
    assert!(!receipt.verify(&qmr1_hash, Some("QMR1")));
    assert!(!verify_receipt(
        vm.req_str("qmr_canonical_encode_hex").unwrap(),
        Some(2),
        Some("QMR1"),
        &to_hex(&qmr1_hash),
    ));
    // A v2 receipt under the QMR1 domain never matches the published v2 hash.
    assert!(!verify_receipt(
        vm.req_str("qmr_canonical_encode_hex").unwrap(),
        Some(2),
        Some("QMR1"),
        PUBLISHED_QMR_HASH,
    ));
    // Version 1 with QMR1 domain also never verifies.
    assert!(!verify_receipt(
        vm.req_str("qmr_canonical_encode_hex").unwrap(),
        Some(1),
        Some("QMR1"),
        &to_hex(&qmr1_hash),
    ));
    assert!(verify_receipt(
        vm.req_str("qmr_canonical_encode_hex").unwrap(),
        Some(2),
        None,
        PUBLISHED_QMR_HASH,
    ));
    // Sanity: the receipt reconstructed from named fields matches the published hash.
    let from_fields = QMRReceipt {
        version: vm.req_u64("qmr_version").unwrap() as u8,
        genesis_hash: from_hex_array::<32>(vm.req_str("genesis_hash").unwrap()).unwrap(),
        source_txid: from_hex_array::<32>(vm.req_str("source_txid").unwrap()).unwrap(),
        source_vout: vm.req_u64("source_vout").unwrap() as u32,
        destination_commitment: from_hex_array::<32>(vm.req_str("destination_commitment").unwrap())
            .unwrap(),
        policy_id: vm.req_str("policy").unwrap().to_string(),
        algo_id: vm.req_str("algo_id").unwrap().to_string(),
        algo_version: vm.req_u64("algo_version").unwrap() as u16,
        txid: from_hex_array::<32>(vm.req_str("txid").unwrap()).unwrap(),
        block_height: vm.req_u64("block_height").unwrap() as u32,
        confirm_block_hash: from_hex_array::<32>(vm.req_str("confirming_block_hash").unwrap())
            .unwrap(),
    };
    assert_eq!(from_fields.qmr_hash(), qmr2_hash);
}
