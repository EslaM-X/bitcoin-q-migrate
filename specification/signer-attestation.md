# Signer Attestation — coordinator-verifiable stateful-signer evidence

Purpose (mailing-list feedback, hunterinvariants Q3): a counter plus
stateless fallback works **iff** (a) state is durably reserved before a
signature is released, and (b) a restored/cloned device cannot resume
stale state. This record specifies the evidence a signing device presents
per signature so a coordinator can check (a) and detect violations of (b).

## Record (canonical TLV, domain-separated)

`AttHash = SHA256("QMATT1" ‖ CanonicalEncode(A))`, fields in order
(`1-byte id ‖ u16be length ‖ value`):

| id | field | type |
|---|---|---|
| 0x01 | device_id | 32 B, stable per-device identifier |
| 0x02 | counter | u64be, value this signature consumes |
| 0x03 | last_seen_counter | u64be, durable high-water mark before signing |
| 0x04 | flags | u8: bit0 restored, bit1 sibling_restored, bit2 reserved_before_release |
| 0x05 | path | ascii `compact` / `fallback` |
| 0x06 | algo_id | ascii, registry identifier |

## Coordinator verification (`MSE-ERR-ATT-*`)

For each attestation, in sequence order:

- **ATT-01** compact path with `counter ≤ last_seen_counter` — rollback.
- **ATT-02** compact path with `restored` set — restored devices MUST use
  the stateless fallback (MSE-1 STF-03).
- **ATT-03** compact path with `reserved_before_release` clear — the
  counter was not durably reserved before release (power-loss unsafe).
- **ATT-04** compact path with `sibling_restored` set — a sibling restored
  from the same backup may exist; uniqueness unestablished → fallback.
- **ATT-05** the same `counter` presented by **two different** device_ids
  — clone/restore reuse detected. This is the cross-device check a single
  device cannot perform on itself.
- **ATT-06** per-device sequence counters not strictly increasing.

The `fallback` (stateless) path is exempt from ATT-02..04.

## Honesty boundary (normative)

Attestation makes violations **detectable** by a coordinator who has seen
the device's earlier attestations; it does not by itself prove a device
enforces the rules, and **device attestation alone does not establish
that two restored devices cannot reuse signer state**. Prevention still
rests on: durable reserve-before-release in the signer, unique device
numbering on restore, and mandatory fallback whenever uniqueness or
durability is uncertain (MSE-1 §6). Coordinators MUST fall back rather
than trust an attestation that cannot be checked against history.

Reference implementation: `SignerAttestation` /
`evaluate_attestation_sequence` in `prototype/qmigrate/mse.py`, with
adversarial tests (rollback, clone collision, reservation, sibling).
