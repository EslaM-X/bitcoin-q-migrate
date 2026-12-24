# Security policy and honesty boundaries

## Scope

Q-Migrate is an **independent research specification and conformance test
suite** for the *migration act* of Bitcoin UTXOs. It is not a consensus
proposal, a wallet product, an audited cryptographic library, or a custody
solution.

## What the code in this repository IS

- A deterministic specification of the MSE-1 predicate, QMR v2 canonical
  receipt, QMATT1 signer attestation, and the 10-state lifecycle transition
  relation.
- Four cross-checking implementations of the published conformance vectors:
  Python reference (`prototype/`), zero-dependency Rust
  (`implementations/rust/`), stdlib-only Go (`implementations/go/`), and a
  pure-JS offline demo engine (`docs/demo/qmigrate.js`).
- A REAL `bitcoind -regtest` harness (`regtest/harness.py`) that proves chain,
  receipt, reorg, and competing-spend behaviour on genuine Bitcoin Core
  blocks, with real Bitcoin Core transaction signatures.
- Deterministic adversarial, negative, fuzz, PSBT, and bounded invariant
  test suites.

## What the code in this repository IS NOT

- **Not production cryptography.** "Signatures" in `prototype/` and the
  independent verifiers are HMAC/SHA-256 simulation stand-ins modelling
  sighash coverage, or pre-evaluated predicate booleans from
  `test-vectors/negative.json`. No ECDSA/Schnorr/post-quantum signing or
  verification is implemented. **Never use this code to custody funds.**
- **Not a Bitcoin Core patch and not a consensus change.** QMR is optional
  and off-chain; no block space, opcode, standardness rule, or fee policy is
  requested.
- **Not an endorsement of any PQ algorithm.** Registry entries are
  evaluation candidates, fail-closed, pending independent cryptographic
  review and final parameters.
- **Not an attestation of uniqueness.** QMATT1 makes stateful-signer
  rollback, missing reservation, and clone reuse *detectable*; it cannot
  prove two restored devices will not reuse state. The stateless fallback is
  mandatory whenever uniqueness or durability is uncertain.
- **Not a substitute for trusted display or malware resistance.** A
  compromised device or display defeats any migration envelope.

## Reporting a defect

Open a GitHub issue using `.github/ISSUE_TEMPLATE/bug-or-test-gap.md`. For a
cryptographic vulnerability in the *specification* (not merely the simulation
code), please additionally email the maintainer privately before public
disclosure so a corrected vector and spec revision can be prepared.

Security-relevant defects are graded by whether they can (a) cause a wallet to
sign a destination substitution, (b) permit a silent policy downgrade or
replay, (c) permit stateful-signer nonce/key reuse, or (d) cause premature
key retirement (`BROADCAST ≠ CONFIRMED`).

## Verification and supply chain

- Deterministic vectors: `test-vectors/vectors.json`,
  `test-vectors/negative.json`, `test-vectors/psbt-example.json`.
- Published QMRHash:
  `e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70`.
- `SHA256SUMS` covers all release artefacts; verify with
  `sha256sum -c SHA256SUMS` (or `Get-FileHash` on Windows — see
  `docs/signing.md`).
- CI runs Python, Rust, Go, Node, real Regtest, regenerates every vector and
  fails on any drift.

## Status disclosure

Draft BIP text is under review at `bitcoin/bips#2434`. No BIP number is
assigned, no editor endorsement exists, and no wallet implementation has
adopted MSE-1. Claims to the contrary are inaccurate.
