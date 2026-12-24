# Changelog

All notable changes to Q-Migrate are documented here. Version numbering is
research-release semantic versioning, not a BIP version.

## [0.2.3] — 2026-12-24

### Added
- **Independent Rust verifier** (`implementations/rust/`): zero external
  crates; own FIPS 180-4 SHA-256, strict JSON parser, canonical TLV/QMR v2,
  MSE-1 checks 1–9, 10-state lifecycle; reproduces published QMRHash and all
  29 negative vectors.
- **Independent Go verifier** (`implementations/go/`): stdlib only; same
  vector coverage and CLI conformance report.
- **Machine-readable negative vectors** (`test-vectors/negative.json`): 18
  MSE-1 error-code cases, 6 QMR cases, 5 lifecycle cases; generated directly
  from the reference validator by `prototype/generate_negative_vectors.py`.
- **Offline interactive demo** (`docs/demo/`): pure-JS SHA-256 + TLV + MSE-1
  + lifecycle; live scenario buttons (destination substitution, downgrade,
  HYBRID_AND→PQ_ONLY, stateful signer power-loss/sibling-restore, reorg after
  RECONCILED, competing spend, illegal transition) and Node conformance test.
- **BIP-174 PSBT mapping** (`specification/psbt-mapping.md`,
  `prototype/qmigrate/psbt.py`, `test-vectors/psbt-example.json`,
  `prototype/test_psbt.py`): Layer 0 derives all MSE inputs from standard
  PSBT fields with zero extensions; Layer 1 `QMIGRATE-EXP` `0xFC` keys are
  explicitly non-standard/internal-only per BIP-174.
- **Real Bitcoin Core Regtest harness** (`regtest/`): actual `bitcoind` +
  `bitcoin-cli` migration, `invalidateblock` reorg, `UNKNOWN` withdrawal,
  fresh receipt bound to replacement block, competing spend → `CONFLICTED`;
  clean skip when binaries are absent.
- **Deterministic property-based fuzzing** (`prototype/qmigrate/fuzz.py`,
  `prototype/test_fuzz.py`): strict canonical TLV decoder, 2,000 random /
  bit-flip / truncation / reordering mutations, 1,000 random lifecycle
  sequences, defence-in-depth evidence scan.
- **Credibility artefacts**: `SECURITY.md`, `CHANGELOG.md`, `docs/signing.md`,
  `docs/spec-at-a-glance.md`, `docs/outreach/second-implementation-announcement.md`,
  `test-vectors/CONFORMANCE.md`, `SHA256SUMS`, expanded CI matrix.

### Fixed / clarified
- `specification/mse-1.md` empty §3 replaced with normative evaluation order,
  aggregation and fail-closed exceptions.
- `formal-model/model_check.py`: invariants I2 and I6 are now actually
  asserted (all I1–I9); terminology corrected to "exhaustive bounded BFS
  explorer" instead of overclaiming an unbounded LTL model checker.
- `specification/state-machine.md` updated with the exact checked path count
  and invariant list.
- `README.md`, `docs/limitations.md`, `docs/reviewer-qa.md`, `CITATION.cff`
  synchronised with actual test counts, QMATT1, PR #2434, and CI.

## [0.2.2] — 2026-12-19
- Added `specification/signer-attestation.md` (QMATT1) and stateful-signer
  interlock checks STF-01..05 in response to `hunterinvariants'` mailing-list
  review.
- Published `docs/reviewer-qa.md` and round-2 mailing-list reply.

## [0.2.1] — 2026-12-17
- Published standalone `prototype/verifier.py` auditor path; 38 adversarial
  tests; BIP-3 draft text.

## [0.2.0] — 2026-12-15
- Initial public research specification: MSE-1, QMR v2, lifecycle state
  machine, adversarial prototype, prior-art elimination and paper.
