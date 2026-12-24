# Security Requirements (MSE-1 companion)

Keywords MUST/MUST NOT/SHOULD follow RFC 2119 usage.

## Wallet implementing MSE-1
- MUST evaluate MSE-1 before signing, before broadcast, and after
  confirmation; MUST fail closed on unknown algorithms/policies/fields.
- MUST display destination address, amount, fee, and policy label from the
  *signed* transaction for owner confirmation (trusted-display path is the
  implementation's responsibility; MSE-1 cannot fix a lying screen).
- MUST persist consumed intent IDs and stateful-signer high-water marks
  durably; MUST NOT offer compact stateful signing paths without durable
  monotonic state. The counter MUST be reserved durably before any
  signature is released; restored/cloned-sibling uncertainty forces the
  stateless fallback. Coordinators MAY verify per-signature signer
  attestations (device identity, counter monotonicity, restored/sibling
  flags, path); device attestation alone MUST NOT be treated as proof
  that two restored devices cannot reuse signer state.
- MUST NOT delete source keys, rotate seeds, or report "migrated" before
  `RECONCILED`.
- MUST NOT discard the last way to recover source keys on the basis of
  `RECONCILED` alone: retirement requires an explicit recovery-policy
  decision together with the wallet's local confirmation-depth policy,
  because a reorg can resurrect the source output after reconciliation.
- MUST include seeds/keys/xpubs/entropy in no evidence, log, receipt, or
  analytics payload. Logs are evidence too.
- SHOULD support watch-only verification (QMR + chain data, no keys) for
  auditors and inheritance executors.

## Auditor / verifier
- MUST recompute destination commitment and QMRHash from chain data;
  MUST check genesis binding; MUST treat `verification_result` as an
  attestation to be weighed, not a fact.
- MUST report `UNKNOWN` rather than guessing when chain data is
  unavailable or ambiguous (reorgs included: confirmation depth policy is
  the auditor's, stated explicitly).

## Coordinator / PSBT creator (untrusted by design)
- MAY assemble transactions; MUST NOT be trusted for destination, amount,
  policy, or fee. Signers re-run MSE-1 regardless of coordinator claims.
- MUST NOT request seed/key material from owners for "migration assistance".
  Any such request is fraudulent by definition in this framework.

## Algorithm agility governance
- Registry additions/changes MUST ship with: exact parameter set, reference
  vectors, performance measurements (sign/verify time, size, memory on
  constrained hardware), and independent review. Version pinning is
  mandatory; silent parameter drift is a `MSE-ERR-ALG-02` failure.

## Recovery
- Recovery paths (seed-based ZK proofs, commit/reveal, PACTs) are
  *rescue* mechanisms for a future freeze regime — out of scope for MSE-1
  migration, governed by their own specifications. MSE-1 requires only:
  recovery authority MUST NOT be centralised, recovery rules MUST be the
  spending conditions the owner accepted in advance, and no recovery
  design may use inactivity as evidence of abandonment.
