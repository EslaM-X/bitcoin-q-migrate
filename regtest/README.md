# Real Bitcoin Core Regtest harness

This directory contains a **real** `bitcoind -regtest` integration harness — not
a mock. It drives `bitcoin-cli` over RPC and proves on actual Bitcoin Core
blocks that:

1. a migration transaction spending a classical UTXO confirms in block A;
2. `QMR_A` is built from `getblockhash(H)` **reversed to internal byte order**,
   and audits clean (`version=2`, `QMRHash`, `0x0B` active-chain + inclusion);
3. `invalidateblock(A)` makes `QMR_A` stale; the lifecycle withdraws from
   `RECONCILED` to `UNKNOWN` (hunterinvariants' reorg case);
4. mining replacement block B at the same height requires a **fresh** receipt
   `QMR_B ≠ QMR_A` bound to the new `0x0B`, then re-reconciliation;
5. a higher-fee competing spend of the same UTXO confirms in block D and the
   lifecycle reaches `CONFLICTED`, with `QMR_B` stale.

## Run

```bash
# With Bitcoin Core installed on PATH:
python3 regtest/harness.py
python3 -m unittest discover -s regtest -v

# Or with explicit binaries:
BITCOIND=/path/to/bitcoind BITCOINCLI=/path/to/bitcoin-cli python3 regtest/harness.py
```

When `bitcoind`/`bitcoin-cli` are absent, `harness.py` prints `SKIP` (exit 0)
and `TestRealRegtest` is skipped by `unittest`; `TestOfflineFixtures` is
explicitly labelled as fixture-based and never claims to be a Regtest proof.

## CI

`.github/workflows/tests.yml` downloads and verifies Bitcoin Core from
bitcoincore.org (with SHA256 + signature verification instructions in
`docs/signing.md`) and runs the full real-regtest suite on Ubuntu.

## Boundaries

- No consensus change; QMR is off-chain and optional.
- Transaction signatures come from Bitcoin Core's real regtest wallet.
- The PQ authorization layer remains a simulation boundary until standardised
  PQ scripts exist — this harness proves the chain, receipt, reorg and
  lifecycle behaviour, not production PQ cryptography.
- Regtest data directory is temporary and deleted on clean exit.
