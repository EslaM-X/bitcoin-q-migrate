package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// QMRDomain is the domain tag for v2 receipts: QMRHash = SHA256("QMR2" || CanonicalEncode(E)).
	QMRDomain = "QMR2"
	// QMRVersion is the only receipt version a v2 verifier accepts.
	QMRVersion = 2
)

// Field identifiers of the v2 canonical TLV encoding.
const (
	tagVersion           byte = 0x01
	tagGenesisHash       byte = 0x02
	tagSourceTxid        byte = 0x03
	tagSourceVout        byte = 0x04
	tagDestinationCommit byte = 0x05
	tagPolicyID          byte = 0x06
	tagAlgoID            byte = 0x07
	tagAlgoVersion       byte = 0x08
	tagTxid              byte = 0x09
	tagBlockHeight       byte = 0x0A
	tagConfirmBlockHash  byte = 0x0B
	tlvHeaderLen              = 3 // 1-byte id || u16be length
)

// Exact byte lengths of fixed-size QMR v2 fields. A value of -1 marks a
// variable-length ASCII field.
var fieldLengths = map[byte]int{
	tagVersion:           1,
	tagGenesisHash:       32,
	tagSourceTxid:        32,
	tagSourceVout:        4,
	tagDestinationCommit: 32,
	tagPolicyID:          -1,
	tagAlgoID:            -1,
	tagAlgoVersion:       2,
	tagTxid:              32,
	tagBlockHeight:       4,
	tagConfirmBlockHash:  32,
}

// QMRReceipt is a v2 Quantum Migration Receipt. All 32-byte hash fields use
// Bitcoin internal byte order (serialized header order), never RPC display order.
type QMRReceipt struct {
	Version               uint8
	GenesisHash           [32]byte
	SourceTxid            [32]byte
	SourceVout            uint32
	DestinationCommitment [32]byte
	PolicyID              string
	AlgoID                string
	AlgoVersion           uint16
	Txid                  [32]byte
	BlockHeight           uint32
	ConfirmBlockHash      [32]byte
}

func appendTLV(dst []byte, tag byte, value []byte) []byte {
	dst = append(dst, tag, byte(len(value)>>8), byte(len(value)))
	return append(dst, value...)
}

func isASCII(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// CanonicalEncode serializes a receipt in strict v2 TLV order.
func (r QMRReceipt) CanonicalEncode() ([]byte, error) {
	if r.Version != QMRVersion {
		return nil, fmt.Errorf("unsupported QMR version %d (must be %d)", r.Version, QMRVersion)
	}
	if !isASCII(r.PolicyID) || !isASCII(r.AlgoID) {
		return nil, errors.New("policy_id and algo_id must be non-empty ASCII")
	}
	if len(r.PolicyID) > 0xFFFF || len(r.AlgoID) > 0xFFFF {
		return nil, errors.New("ASCII TLV field exceeds u16 length")
	}
	var out []byte
	out = appendTLV(out, tagVersion, []byte{r.Version})
	out = appendTLV(out, tagGenesisHash, r.GenesisHash[:])
	out = appendTLV(out, tagSourceTxid, r.SourceTxid[:])
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], r.SourceVout)
	out = appendTLV(out, tagSourceVout, u32[:])
	out = appendTLV(out, tagDestinationCommit, r.DestinationCommitment[:])
	out = appendTLV(out, tagPolicyID, []byte(r.PolicyID))
	out = appendTLV(out, tagAlgoID, []byte(r.AlgoID))
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], r.AlgoVersion)
	out = appendTLV(out, tagAlgoVersion, u16[:])
	out = appendTLV(out, tagTxid, r.Txid[:])
	binary.BigEndian.PutUint32(u32[:], r.BlockHeight)
	out = appendTLV(out, tagBlockHeight, u32[:])
	out = appendTLV(out, tagConfirmBlockHash, r.ConfirmBlockHash[:])
	return out, nil
}

// DecodeQMR parses canonical v2 TLV bytes with fail-closed validation:
// ids strictly increasing 0x01..0x0B, exact field lengths, no unknown ids,
// no missing fields, no trailing bytes, and version == 2.
func DecodeQMR(data []byte) (QMRReceipt, error) {
	var r QMRReceipt
	var prev byte
	for pos := 0; pos < len(data); {
		if len(data)-pos < tlvHeaderLen {
			return r, fmt.Errorf("truncated TLV header at offset %d", pos)
		}
		tag := data[pos]
		length := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += tlvHeaderLen
		want, ok := fieldLengths[tag]
		if !ok {
			return r, fmt.Errorf("unknown field id 0x%02x at offset %d", tag, pos-tlvHeaderLen)
		}
		if tag <= prev {
			return r, fmt.Errorf("field id 0x%02x out of order or duplicated", tag)
		}
		prev = tag
		if want >= 0 && length != want {
			return r, fmt.Errorf("field 0x%02x has length %d, expected %d", tag, length, want)
		}
		if len(data)-pos < length {
			return r, fmt.Errorf("truncated value for field 0x%02x", tag)
		}
		value := data[pos : pos+length]
		pos += length

		switch tag {
		case tagVersion:
			if length != 1 || value[0] != QMRVersion {
				return r, fmt.Errorf("version %d rejected (must be %d)", value[0], QMRVersion)
			}
			r.Version = value[0]
		case tagGenesisHash:
			copy(r.GenesisHash[:], value)
		case tagSourceTxid:
			copy(r.SourceTxid[:], value)
		case tagSourceVout:
			r.SourceVout = binary.BigEndian.Uint32(value)
		case tagDestinationCommit:
			copy(r.DestinationCommitment[:], value)
		case tagPolicyID:
			s := string(value)
			if !isASCII(s) {
				return r, errors.New("non-ASCII or empty policy_id")
			}
			r.PolicyID = s
		case tagAlgoID:
			s := string(value)
			if !isASCII(s) {
				return r, errors.New("non-ASCII or empty algo_id")
			}
			r.AlgoID = s
		case tagAlgoVersion:
			r.AlgoVersion = binary.BigEndian.Uint16(value)
		case tagTxid:
			copy(r.Txid[:], value)
		case tagBlockHeight:
			r.BlockHeight = binary.BigEndian.Uint32(value)
		case tagConfirmBlockHash:
			copy(r.ConfirmBlockHash[:], value)
		}
	}
	if prev != tagConfirmBlockHash {
		return r, fmt.Errorf("incomplete receipt: last field id 0x%02x, expected 0x%02x", prev, tagConfirmBlockHash)
	}
	return r, nil
}

// DomainHash returns SHA256(domain || encoded).
func DomainHash(domain string, encoded []byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(encoded)
	return h.Sum(nil)
}

// QMRHash computes SHA256("QMR2" || encoded) and returns lowercase hex.
func QMRHash(encoded []byte) string {
	return hex.EncodeToString(DomainHash(QMRDomain, encoded))
}

// VerifyReceipt performs strict v2 canonical decode and domain-separated hash
// verification. versionByte (when non-nil) and domain override the expected
// version tag and hash domain; any value other than version 2 or "QMR2" fails.
func VerifyReceipt(encodedHex string, versionByte *int, domain string, expectedHash string) bool {
	raw, err := hex.DecodeString(encodedHex)
	if err != nil {
		return false
	}
	receipt, err := DecodeQMR(raw)
	if err != nil || receipt.Version != QMRVersion {
		return false
	}
	if versionByte != nil && *versionByte != QMRVersion {
		return false
	}
	if domain != "" && domain != QMRDomain {
		return false
	}
	want, err := hex.DecodeString(expectedHash)
	if err != nil || len(want) != sha256.Size {
		return false
	}
	return subtle.ConstantTimeCompare(DomainHash(QMRDomain, raw), want) == 1
}
