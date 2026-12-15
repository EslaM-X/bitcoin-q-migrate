# Q-MIGRATE — Bitcoin Post-Quantum Migration Safety Framework

> **Your Keys. Your Coins. Your Migration. No Central Authority.**
>
> *Verify before migration. Prove after migration. Hold when ownership is uncertain.*

**Status: independent research specification v0.2 (15 Dec 2026). Not a BIP, not
implemented in Bitcoin Core, not audited. No consensus change is requested by
this document.**

Bitcoin's move to post-quantum signatures is necessary but not sufficient. A
signature scheme answers *"can the owner spend?"* It does not answer *"did this
specific migration move the right UTXO, to the destination the owner chose,
under a policy at least as strong as before, on the right network, with a
stateful signer that has not rolled back — and can anyone re-check that
afterwards without trusting the wallet that did it?"*

Q-Migrate fills that gap. It is an **algorithm-agnostic safety envelope** that
surrounds a migration transaction: a deterministic validation predicate
(MSE-1), a canonical evidence receipt (QMR), an explicit lifecycle state
machine, a failure taxonomy (`REJECTED` / `UNKNOWN` / `CONFLICTED`), and an
open adversarial test suite — built to be adoptable *regardless* of which
post-quantum signature scheme, output type, or legacy-coin policy the Bitcoin
community eventually chooses.

```mermaid
flowchart TD
    A["Legacy Bitcoin UTXO<br/>classical signature"] --> B["Ownership-preserving<br/>migration transaction"]
    B --> C["MSE-1 Validation Engine<br/>ownership · binding · policy · PQ · stateful-signer · replay"]
    C -->|pass| D["Q-Migrate Receipt (QMR)<br/>cryptographic verification<br/>no secrets, ever"]
    C -->|fail| X["REJECTED — do not broadcast"]
    D --> E["Quantum-Resistant UTXO<br/>PQ-only or Hybrid AND policy"]
    E --> F["Reconciliation<br/>BROADCAST ≠ CONFIRMED ≠ VERIFIED ≠ RECONCILED"]
```

## Why this exists — the honest prior-art position

This project does **not** claim to invent a post-quantum signature. That work
is already underway and is credited throughout:

| Prior work | What it already covers | What Q-Migrate adds |
|---|---|---|
| **BIP-360 (P2MR)** | Output type with no exposed key-path pubkey; long-exposure resistance | Migration safety + evidence around spends *into* such outputs |
| **BIP-361** | Legacy sunset phases + rescue-protocol direction | A policy-neutral wallet/audit layer compatible with any sunset outcome |
| **SHRINCS / OP_CHECKSHRINCS** (Blockstream Research) | Compact stateful hash-based PQ signatures | A stateful-signer safety interlock + migration test vectors for stateful schemes |
| **Hourglass V2** | Rate-limiting P2PK spends (1 BTC/block) | Nothing competing — Q-Migrate is compatible, not alternative, policy |
| **BitMEX Research (Feb 2026)** commit/reveal + seed/ZK recovery | Post-freeze *rescue* of quasi-frozen coins | Pre-freeze *migration* safety; explicitly forbids revealing seeds/keys on-chain for migration |
| **PACTs** (Paradigm, May 2026) | Timestamped address-control commitments for non-seed wallets | Receipt format + lifecycle for the migration itself, not only rescue eligibility |

Full elimination analysis: [`research/prior-art.md`](research/prior-art.md).
If critical review shows a component is already covered elsewhere, that
component will be merged upstream or withdrawn — that is a stated project rule,
not rhetoric (see [`paper/Q-MIGRATE_v0.2.md` §13](paper/Q-MIGRATE_v0.2.md)).

## The three contributions

1. **MSE-1 — Migration Safety Envelope** (`specification/mse-1.md`)
   A deterministic predicate `MSE(U_s, U_d, A_s, A_d, P, ctx)` with named
   checks and error codes: ownership authorization, destination binding,
   policy monotonicity (no silent downgrade), PQ-algorithm registry
   (fail-closed), stateful-signer interlock, replay/context binding
   (including network genesis — cross-network replay is rejected), and a
   no-secret-leakage rule.

2. **QMR — Quantum Migration Receipt** (`specification/qmr-format.md`)
   A canonical, domain-separated evidence record:
   `QMRHash = SHA256("QMR1" ‖ CanonicalEncode(E))`. The receipt *is not* a
   signature and proves nothing by itself — ownership proof remains Bitcoin's
   spend rules. In v0.2 the QMR is optional and off-chain; no block space is
   requested for it.

3. **Lifecycle + failure taxonomy** (`specification/state-machine.md`)
   `DISCOVERED → PREPARED → AUTHORIZED → BROADCAST → CONFIRMED → VERIFIED →
   RECONCILED`, with `REJECTED`, `UNKNOWN`, and `CONFLICTED` as first-class
   outcomes. A wallet must never delete old keys or mark a migration complete
   from `BROADCAST` alone.

Plus a runnable reference validator and adversarial tests
([`prototype/`](prototype/)) and a machine-checked state-machine model
([`formal-model/`](formal-model/)) — every security claim in the paper maps
to at least one reproducible test.

## Principles (non-negotiable)

- **Inactivity ≠ lost ownership.** No confiscation, freeze, or redistribution
  is proposed here, under any justification.
- **No central authority.** No admin key, no oracle, no certificate issuer, no
  migration coordinator with custody.
- **Algorithm agility without downgrade.** The envelope names algorithms
  through an explicit registry; changing the registry is a reviewed protocol
  decision, never a single wallet's silent choice.
- **Secrets never go on-chain.** In particular, Q-Migrate rejects — for
  migration purposes — any scheme that publishes a seed phrase or private key
  in an `OP_RETURN` (see prior-art analysis of the BitMEX commit/reveal
  diagram). Such a reveal is one-time, links the wallet's history, and lets
  any observer (or a censoring miner inside the confirmation window) take
  everything the reveal exposes.
- **Fail closed, classify honestly.** `UNKNOWN` is a better answer than a
  confident wrong one.

## Repository map

```
paper/            Q-MIGRATE_v0.2.md — full research paper
research/         prior-art · threat-model · quantum-risk · design-rationale
specification/    mse-1 · qmr-format · state-machine · security-requirements
bip-draft/        draft BIP text (submit only after mailing-list vetting, per BIP-2/3)
prototype/        reference MSE validator + QMR + tests (Python, stdlib only)
test-vectors/     deterministic vectors generated by the prototype
benchmarks/       signature-size / throughput comparison reproduced from literature
formal-model/     BFS model-checker for the lifecycle invariants
audits/           reviewer checklist
docs/             FAQ · limitations · outreach drafts · launch checklist
.github/          issue / PR / discussion templates
```

## Quick start (verify everything yourself)

```bash
cd prototype
python3 -m unittest test_qmigrate -v     # adversarial suite
python3 ../formal-model/model_check.py   # lifecycle invariants
python3 generate_vectors.py              # rebuild test-vectors/vectors.json
```

The prototype is a *simulation harness* for the envelope logic. Its toy
signatures are HMAC-style stand-ins, clearly labelled — it is **not**
production cryptography and must never custody real funds.

## How to engage (the correct doors, in order)

1. **Read & attack the paper** — open an issue using the templates here.
   Prior-art reports ("this already exists in X") are the most valuable
   contribution possible.
2. **Delving Bitcoin** — technical discussion draft in
   [`docs/outreach/delving-bitcoin-post.md`](docs/outreach/delving-bitcoin-post.md).
3. **bitcoindev mailing list** — per BIP-2/BIP-3, ideas are vetted there
   *before* any BIP pull request. Draft in
   [`docs/outreach/mailing-list-email.md`](docs/outreach/mailing-list-email.md).
4. **`bitcoin/bips` PR** — only after mailing-list discussion, using
   [`bip-draft/`](bip-draft/). Authors do not self-assign BIP numbers.

Please do **not** open this paper as a PR against `bitcoin/bitcoin`: Bitcoin
Core's `CONTRIBUTING.md` requires consensus changes to be preceded by
extensive mailing-list discussion and a numbered BIP, and code PRs must be
understood and tested by their author. A paper-only PR there would be closed —
correctly — and would waste the exact goodwill this project needs.

## Licence & independence

Reference code: MIT. Research documentation: CC BY 4.0 (BIP text prepared
under BSD-2-Clause for compatibility with the BIPs repository — see
`bip-draft/`). No token, no sale, no fee, no dependency on any other product.
`bitcoin-q-migrate` is fully independent and lives at
<https://github.com/EslaM-X/bitcoin-q-migrate> (independent of any other
project or product).

---

*Bitcoin must evolve its cryptography without surrendering ownership,
decentralization, or verifiability.*
