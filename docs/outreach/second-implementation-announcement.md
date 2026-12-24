# Draft announcement — independent implementations + Regtest proof

> Use only after you have personally run every command below and verified the
> checksums. Do not claim endorsement, BIP acceptance, or production security.
> Post on the existing bitcoindev thread and/or as a reply to
> `bitcoin/bips#2434` — do not open new duplicate threads or PRs.

---

**Subject:** Re: Q-Migrate MSE-1 — independent Rust + Go verifiers, negative vectors, and Regtest reorg proof

Following `hunterinvariants'` review condition (a second independent
implementation matching the published vectors), Q-Migrate v0.2.3 now has:

1. **Three additional independent implementations**, sharing no code with the
   Python authoring prototype:
   - Rust (`implementations/rust/`): zero external crates, own SHA-256 and
     strict JSON parser;
   - Go (`implementations/go/`): standard library only;
   - pure-JS offline demo engine (`docs/demo/qmigrate.js`) with a Node
     conformance test and interactive browser scenarios.

   All reproduce the published `QMRHash`
   `e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70` and
   every case in the new machine-readable `test-vectors/negative.json`
   (18 MSE-1 error-code cases, 6 QMR cases, 5 lifecycle cases).

2. **Real Bitcoin Core Regtest proof** (`regtest/harness.py`), not a mock:
   mature a classical UTXO, sign and broadcast a real migration transaction,
   confirm in block A, build `QMR_A` from `getblockhash(H)` reversed to
   internal byte order, `invalidateblock(A)` → `QMR_A` stale and the lifecycle
   withdraws to `UNKNOWN`, mine replacement block B at the same height and
   re-verify with a fresh `QMR_B ≠ QMR_A`, then confirm a competing spend →
   `CONFLICTED`. The harness is skipped (never faked) when `bitcoind` is
   absent, and CI installs Bitcoin Core.

3. **Normative cleanups:**
   - `specification/mse-1.md` §3 now specifies evaluation order, aggregation
     and the `RPL-03` fail-closed exception;
   - `formal-model/model_check.py` now asserts all documented invariants I1–I9
     (I2 and I6 were previously unchecked) and honestly describes itself as an
     exhaustive bounded BFS explorer of the finite transition relation;
   - `specification/psbt-mapping.md` derives all MSE-1 inputs from **standard**
     BIP-174 fields (Layer 0, zero extensions), keeping `0xFC` proprietary
     keys explicitly experimental/internal-only per BIP-174.

Reproduce:

```bash
cd prototype && python3 -m unittest discover -p "test_*.py" -v && cd ..
cd implementations/rust && cargo test && cargo run && cd ../..
cd implementations/go && go test ./... && go run . && cd ../..
cd docs/demo && node test_demo.mjs && cd ../..
python3 formal-model/model_check.py
python3 regtest/harness.py
```

Boundaries unchanged: no consensus change, QMR optional and off-chain,
algorithm-layer signatures are simulation stand-ins (not production PQ
cryptography), and no BIP number or endorsement is claimed. Feedback on vector
semantics or the PSBT Layer-0 mapping is welcome.

---
