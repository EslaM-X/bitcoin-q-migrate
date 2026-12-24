//! QMR v2 canonical TLV codec and domain-tagged hash verification.
//!
//! `QMRHash = SHA256("QMR2" || CanonicalEncode(E))`.
//! All 32-byte hash fields are in **internal** byte order (serialized header
//! order), not RPC display order.

use crate::sha256::{digest_pair, from_hex, from_hex_array, to_hex};

pub const DOMAIN: &str = "QMR2";
pub const VERSION: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QMRReceipt {
    pub version: u8,
    pub genesis_hash: [u8; 32],
    pub source_txid: [u8; 32],
    pub source_vout: u32,
    pub destination_commitment: [u8; 32],
    pub policy_id: String,
    pub algo_id: String,
    pub algo_version: u16,
    pub txid: [u8; 32],
    pub block_height: u32,
    pub confirm_block_hash: [u8; 32],
}

fn lp(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + value.len());
    out.push(tag);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    out
}

impl QMRReceipt {
    /// Canonical TLV encoding: ascending field ids 0x01..=0x0B, fixed widths.
    pub fn canonical_encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend(lp(0x01, &[self.version]));
        out.extend(lp(0x02, &self.genesis_hash));
        out.extend(lp(0x03, &self.source_txid));
        out.extend(lp(0x04, &self.source_vout.to_be_bytes()));
        out.extend(lp(0x05, &self.destination_commitment));
        out.extend(lp(0x06, self.policy_id.as_bytes()));
        out.extend(lp(0x07, self.algo_id.as_bytes()));
        out.extend(lp(0x08, &self.algo_version.to_be_bytes()));
        out.extend(lp(0x09, &self.txid));
        out.extend(lp(0x0a, &self.block_height.to_be_bytes()));
        out.extend(lp(0x0b, &self.confirm_block_hash));
        out
    }

    /// `SHA256("QMR2" || CanonicalEncode(E))`.
    pub fn qmr_hash(&self) -> [u8; 32] {
        self.qmr_hash_with_domain(DOMAIN)
    }

    pub fn qmr_hash_with_domain(&self, domain: &str) -> [u8; 32] {
        digest_pair(domain.as_bytes(), &self.canonical_encode())
    }

    /// Verify against an expected hash; `domain` defaults to `"QMR2"` when `None`.
    /// A v2 receipt only verifies under the v2 domain and version 2.
    pub fn verify(&self, expected_hash: &[u8; 32], domain: Option<&str>) -> bool {
        let domain = domain.unwrap_or(DOMAIN);
        if self.version != VERSION || domain != DOMAIN {
            return false;
        }
        constant_time_eq(&self.qmr_hash_with_domain(domain), expected_hash)
    }
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn ascii_field(bytes: &[u8], tag: u8) -> Result<String, String> {
    if bytes.is_empty() || !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(format!(
            "field 0x{tag:02x} must be non-empty printable ASCII"
        ));
    }
    Ok(bytes.iter().map(|&b| b as char).collect())
}

fn fixed<const N: usize>(bytes: &[u8], tag: u8) -> Result<[u8; N], String> {
    if bytes.len() != N {
        return Err(format!(
            "field 0x{tag:02x} must be {N} bytes, got {}",
            bytes.len()
        ));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(bytes);
    Ok(arr)
}

/// Strict canonical TLV decode: no unknown/out-of-order/duplicate fields, exact
/// lengths for every fixed-width field, no trailing bytes, version must be 2.
pub fn decode(bytes: &[u8]) -> Result<QMRReceipt, String> {
    let mut pos = 0usize;
    let mut expected_tag = 0x01u8;

    let mut version = 0u8;
    let mut genesis_hash = [0u8; 32];
    let mut source_txid = [0u8; 32];
    let mut source_vout = 0u32;
    let mut destination_commitment = [0u8; 32];
    let mut policy_id = String::new();
    let mut algo_id = String::new();
    let mut algo_version = 0u16;
    let mut txid = [0u8; 32];
    let mut block_height = 0u32;
    let mut confirm_block_hash = [0u8; 32];

    while pos < bytes.len() {
        if bytes.len() - pos < 3 {
            return Err("truncated TLV header".into());
        }
        let tag = bytes[pos];
        let len = u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        pos += 3;
        if tag > 0x0b {
            return Err(format!("unknown field id 0x{tag:02x}"));
        }
        if tag != expected_tag {
            return Err(format!(
                "field id 0x{tag:02x} out of order or missing (expected 0x{expected_tag:02x})"
            ));
        }
        expected_tag += 1;
        if bytes.len() - pos < len {
            return Err(format!("field 0x{tag:02x} value truncated"));
        }
        let value = &bytes[pos..pos + len];
        pos += len;

        match tag {
            0x01 => version = fixed::<1>(value, tag)?[0],
            0x02 => genesis_hash = fixed::<32>(value, tag)?,
            0x03 => source_txid = fixed::<32>(value, tag)?,
            0x04 => source_vout = u32::from_be_bytes(fixed::<4>(value, tag)?),
            0x05 => destination_commitment = fixed::<32>(value, tag)?,
            0x06 => policy_id = ascii_field(value, tag)?,
            0x07 => algo_id = ascii_field(value, tag)?,
            0x08 => algo_version = u16::from_be_bytes(fixed::<2>(value, tag)?),
            0x09 => txid = fixed::<32>(value, tag)?,
            0x0a => block_height = u32::from_be_bytes(fixed::<4>(value, tag)?),
            0x0b => confirm_block_hash = fixed::<32>(value, tag)?,
            _ => unreachable!(),
        }
    }

    if expected_tag != 0x0c {
        return Err(format!("missing required field 0x{:02x}", expected_tag));
    }
    if version != VERSION {
        return Err(format!(
            "unsupported QMR version {version} (must be {VERSION})"
        ));
    }

    Ok(QMRReceipt {
        version,
        genesis_hash,
        source_txid,
        source_vout,
        destination_commitment,
        policy_id,
        algo_id,
        algo_version,
        txid,
        block_height,
        confirm_block_hash,
    })
}

/// Verify a receipt supplied as canonical hex, with optional version byte and
/// domain tag overrides from conformance vectors.
///
/// Returns `false` (fail closed) on any parse error, wrong version, wrong
/// domain, or hash mismatch.
pub fn verify_receipt(
    encoded_hex: &str,
    version_byte_override: Option<u8>,
    domain_override: Option<&str>,
    expected_hash_hex: &str,
) -> bool {
    if let Some(v) = version_byte_override {
        if v != VERSION {
            return false;
        }
    }
    let Ok(encoded) = from_hex(encoded_hex) else {
        return false;
    };
    let Ok(receipt) = decode(&encoded) else {
        return false;
    };
    if let Some(v) = version_byte_override {
        if receipt.version != v {
            return false;
        }
    }
    let Ok(expected) = from_hex_array::<32>(expected_hash_hex) else {
        return false;
    };
    let domain = domain_override.unwrap_or(DOMAIN);
    if receipt.version != VERSION || domain != DOMAIN {
        return false;
    }
    let computed = digest_pair(domain.as_bytes(), &encoded);
    constant_time_eq(&computed, &expected)
}

/// Encode a receipt to lowercase hex.
pub fn encode_hex(receipt: &QMRReceipt) -> String {
    to_hex(&receipt.canonical_encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::digest;

    fn sample_receipt() -> QMRReceipt {
        QMRReceipt {
            version: 2,
            genesis_hash: [0x11; 32],
            source_txid: [0x22; 32],
            source_vout: 2,
            destination_commitment: [0x33; 32],
            policy_id: "PQ_ONLY".into(),
            algo_id: "SLH-DSA-128s".into(),
            algo_version: 1,
            txid: [0x44; 32],
            block_height: 900_001,
            confirm_block_hash: [0x55; 32],
        }
    }

    #[test]
    fn roundtrip_and_hash() {
        let r = sample_receipt();
        let enc = r.canonical_encode();
        let dec = decode(&enc).unwrap();
        assert_eq!(dec, r);
        assert_eq!(r.qmr_hash(), digest(&[b"QMR2".as_slice(), &enc].concat()));
        assert!(r.verify(&r.qmr_hash(), None));
        assert!(verify_receipt(
            &encode_hex(&r),
            Some(2),
            None,
            &to_hex(&r.qmr_hash())
        ));
    }

    #[test]
    fn rejects_domain_tag_and_version_mismatch() {
        let r = sample_receipt();
        let qmr1_hash = r.qmr_hash_with_domain("QMR1");
        assert!(!r.verify(&qmr1_hash, None));
        assert!(!r.verify(&qmr1_hash, Some("QMR1")));
        assert!(!r.verify(&r.qmr_hash(), Some("QMR1")));
        assert!(!verify_receipt(
            &encode_hex(&r),
            Some(1),
            None,
            &to_hex(&r.qmr_hash())
        ));
    }

    #[test]
    fn rejects_malformed_tlv() {
        let enc = sample_receipt().canonical_encode();
        assert!(decode(&[enc.clone(), vec![0xff]].concat()).is_err());
        assert!(decode(&enc[..enc.len() - 1]).is_err());
        // wrong length for field 0x0B (31 bytes instead of 32)
        let mut bad = enc.clone();
        let last_tag_pos = enc.len() - 35;
        bad[last_tag_pos + 1..last_tag_pos + 3].copy_from_slice(&31u16.to_be_bytes());
        assert!(decode(&bad).is_err());
    }
}
