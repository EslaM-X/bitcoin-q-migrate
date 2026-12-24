//! Shared conformance suite over `vectors.json` and `negative.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::json::{parse, Value};
use crate::lifecycle::{run, State};
use crate::mse::{evaluate, MseInput};
use crate::qmr::{decode, encode_hex, verify_receipt, QMRReceipt};
use crate::sha256::{from_hex, from_hex_array, to_hex};

/// Published QMRHash of the deterministic `valid_migration` vector.
pub const PUBLISHED_QMR_HASH: &str =
    "e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70";

#[derive(Debug, Default)]
pub struct Report {
    pub lines: Vec<String>,
    pub failures: Vec<String>,
}

impl Report {
    fn check(&mut self, ok: bool, label: &str, detail: &str) {
        if ok {
            self.lines.push(format!("[PASS] {label}: {detail}"));
        } else {
            let msg = format!("{label}: {detail}");
            self.lines.push(format!("[FAIL] {msg}"));
            self.failures.push(msg);
        }
    }

    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }
}

pub fn default_paths() -> (PathBuf, PathBuf) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    (
        root.join("../../test-vectors/vectors.json"),
        root.join("../../test-vectors/negative.json"),
    )
}

pub fn load_json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    parse(&text)
}

pub fn check_vectors(doc: &Value, report: &mut Report) -> Result<(), String> {
    let vm = doc.req_object("valid_migration")?;
    let receipt = QMRReceipt {
        version: vm.req_u64("qmr_version")? as u8,
        genesis_hash: from_hex_array::<32>(vm.req_str("genesis_hash")?)?,
        source_txid: from_hex_array::<32>(vm.req_str("source_txid")?)?,
        source_vout: vm.req_u64("source_vout")? as u32,
        destination_commitment: from_hex_array::<32>(vm.req_str("destination_commitment")?)?,
        policy_id: vm.req_str("policy")?.to_string(),
        algo_id: vm.req_str("algo_id")?.to_string(),
        algo_version: vm.req_u64("algo_version")? as u16,
        txid: from_hex_array::<32>(vm.req_str("txid")?)?,
        block_height: vm.req_u64("block_height")? as u32,
        confirm_block_hash: from_hex_array::<32>(vm.req_str("confirming_block_hash")?)?,
    };

    let expected_hex = vm.req_str("qmr_canonical_encode_hex")?;
    let expected_hash = vm.req_str("qmr_hash_hex")?;

    let encoded = encode_hex(&receipt);
    report.check(
        encoded == expected_hex,
        "VECTORS-canonical-encode",
        &format!("{} == published canonical TLV hex", encoded),
    );
    report.check(
        decode(&from_hex(expected_hex)?).ok() == Some(receipt.clone()),
        "VECTORS-strict-decode",
        "canonical TLV decodes back to identical receipt",
    );

    let computed_hash = to_hex(&receipt.qmr_hash());
    report.check(
        computed_hash == expected_hash && computed_hash == PUBLISHED_QMR_HASH,
        "VECTORS-qmr-hash",
        &format!("{computed_hash} == {PUBLISHED_QMR_HASH}"),
    );
    let hash_bytes = from_hex_array::<32>(expected_hash)?;
    report.check(
        receipt.verify(&hash_bytes, None),
        "VECTORS-verify",
        "SHA256(\"QMR2\" || CanonicalEncode(E)) verifies",
    );

    // RPC display hex is byte-reversed relative to internal byte order.
    let display = from_hex_array::<32>(vm.req_str("genesis_hash_rpc_display")?)?;
    let mut reversed = display;
    reversed.reverse();
    report.check(
        reversed == receipt.genesis_hash,
        "VECTORS-genesis-byte-order",
        "reverse(RPC display genesis) == internal genesis field 0x02",
    );
    let mut internal = receipt.genesis_hash;
    internal.reverse();
    report.check(
        internal == display,
        "VECTORS-genesis-display",
        "reverse(internal genesis) == RPC display genesis",
    );
    report.check(
        vm.req_bool("mse_passed")?,
        "VECTORS-mse-passed",
        "published valid_migration envelope passed",
    );
    Ok(())
}

fn expected_checks(v: &Value) -> Result<BTreeMap<String, bool>, String> {
    let mut out = BTreeMap::new();
    for (k, val) in v
        .as_object()
        .ok_or_else(|| "checks must be an object".to_string())?
    {
        out.insert(
            k.clone(),
            val.as_bool()
                .ok_or_else(|| format!("check '{k}' must be a bool"))?,
        );
    }
    Ok(out)
}

pub fn check_negative(doc: &Value, report: &mut Report) -> Result<(), String> {
    // MSE-1 cases
    for case in doc.req_array("mse_cases")? {
        let id = case.req_str("id")?;
        let input = MseInput::from_json(case.req_object("input")?)?;
        let result = evaluate(&input);
        let expected = case.req_object("expected")?;
        let exp_codes: Vec<String> = expected
            .req_array("error_codes")?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| "error_codes must be strings".to_string())
            })
            .collect::<Result<_, _>>()?;
        let exp_passed = expected.req_bool("passed")?;
        let exp_checks = expected_checks(expected.req_object("checks")?)?;
        report.check(
            result.passed == exp_passed && result.error_codes == exp_codes,
            &format!("MSE-{id}"),
            &format!(
                "passed={} codes={:?} (expected passed={} codes={:?})",
                result.passed, result.error_codes, exp_passed, exp_codes
            ),
        );
        report.check(
            result.checks == exp_checks,
            &format!("MSE-CHECKS-{id}"),
            &format!("{:?}", result.checks),
        );
    }

    // QMR receipt cases
    for case in doc.req_array("qmr_cases")? {
        let id = case.req_str("id")?;
        let version_byte = case.opt_u64("version_byte")?.map(|v| v as u8);
        let domain = case.opt_str("domain")?;
        let got = verify_receipt(
            case.req_str("canonical_encode_hex")?,
            version_byte,
            domain,
            case.req_str("expected_hash_hex")?,
        );
        let expect = case.req_bool("expect_verify")?;
        report.check(
            got == expect,
            &format!("QMR-{id}"),
            &format!("verify_receipt={got} (expected {expect})"),
        );
    }

    // Lifecycle cases
    for case in doc.req_array("lifecycle_cases")? {
        let id = case.req_str("id")?;
        let events: Vec<String> = case
            .req_array("events")?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| "event must be a string".to_string())
            })
            .collect::<Result<_, _>>()?;
        let r = run(&events);
        let expect_illegal = match case.get("expected_illegal") {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| "expected_illegal must be bool".to_string())?,
            None => false,
        };
        report.check(
            r.illegal == expect_illegal,
            &format!("LC-ILLEGAL-{id}"),
            &format!("illegal={} (expected {expect_illegal})", r.illegal),
        );
        if let Some(expected_state) = case.opt_str("expected_state")? {
            let want = State::parse(expected_state)
                .ok_or_else(|| format!("unknown expected_state '{expected_state}'"))?;
            report.check(
                r.state == want,
                &format!("LC-STATE-{id}"),
                &format!("state={} (expected {expected_state})", r.state.as_str()),
            );
        }
        if let Some(expect_reconciled) = case.get("expect_reconciled") {
            let expect_reconciled = expect_reconciled
                .as_bool()
                .ok_or_else(|| "expect_reconciled must be bool".to_string())?;
            report.check(
                (r.state == State::Reconciled) == expect_reconciled,
                &format!("LC-RECONCILED-{id}"),
                &format!(
                    "reconciled={} (expected {expect_reconciled})",
                    r.state == State::Reconciled
                ),
            );
        }
        if let Some(history) = case.get("final_history") {
            let want: Vec<String> = history
                .as_array()
                .ok_or_else(|| "final_history must be an array".to_string())?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| "history entry must be a string".to_string())
                })
                .collect::<Result<_, _>>()?;
            report.check(
                r.history == want,
                &format!("LC-HISTORY-{id}"),
                &format!("{} entries", r.history.len()),
            );
        }
    }
    Ok(())
}

/// Run every check in both conformance documents.
pub fn check_documents(vectors: &Value, negative: &Value) -> Result<Report, String> {
    let mut report = Report::default();
    check_vectors(vectors, &mut report)?;
    check_negative(negative, &mut report)?;
    Ok(report)
}
