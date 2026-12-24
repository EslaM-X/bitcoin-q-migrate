# Q-Migrate interactive offline demo

This is a self-contained, offline demo of the Q-Migrate MSE-1 / QMR v2 /
lifecycle rules. It uses the same pure-JS engine (`qmigrate.js`) that the
Node conformance test verifies against `test-vectors/vectors.json` and
`test-vectors/negative.json`.

## Run

No server, no CDN, no dependencies.

- **Simplest:** double-click `index.html` (works over `file://`).
- **Optional local server:** `python -m http.server` from this folder, then
  open the shown URL.

## What it demonstrates (live, computed — no hardcoded pass/fail)

- Published QMR v2 vector: canonical TLV encoding + `QMRHash`
  `e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70`.
- Internal vs RPC display byte order: toggling genesis / `0x0B` to display
  order changes the hash (and fails verification).
- Destination substitution → `MSE-ERR-BIND-01`.
- Policy downgrade PQ→classical → `MSE-ERR-POL-01`.
- `HYBRID_AND → PQ_ONLY` without explicit threat model → `MSE-ERR-POL-03`;
  with explicit change + threat model → pass.
- Stateful signer: durable reservation (safe), release without reservation
  (`STF-04`), sibling restored from same backup (`STF-05`), counter rollback
  (`STF-01`), budget exhaustion (`STF-02`).
- Reorg after `RECONCILED`: `reorg_orphaned → UNKNOWN` then re-confirm +
  fresh receipt bound to block B; competing spend → `CONFLICTED`; illegal
  pre-confirmation reorg / skip-confirmation transitions rejected.

## Verify

```bash
node test_demo.mjs
```

The test imports `qmigrate.js` directly and asserts the published hash,
canonical encoding, every negative MSE/QMR/lifecycle case, and byte-order
round-tripping.

## Boundaries

Simulation/demo only. The MAC/signature layer is a stand-in; no ECDSA/Schnorr
or real PQ cryptography is implemented here. Never use this demo to custody
funds. See `../../SECURITY.md`.
