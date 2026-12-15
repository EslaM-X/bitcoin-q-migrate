# Contributing to Q-Migrate

Q-Migrate is independent research. It seeks rigorous, hostile, useful review —
a Bitcoin developer who can demonstrate that a component duplicates prior art
has made the single most valuable contribution this project can receive.

## Ground rules (mirroring bitcoin/bips BIP-2/3 and bitcoin/bitcoin CONTRIBUTING)

1. **Search prior art first.** Before proposing anything, read
   [`research/prior-art.md`](research/prior-art.md) and search the
   bitcoindev mailing list, Delving Bitcoin, and the BIPs repository. If it
   already exists, say so with a link — duplicate-work reports are welcome
   issues (use the *Prior art / duplication* template), not embarrassments.
2. **Correct venue.** This repository is for the Q-Migrate specification,
   prototype, and tests. Protocol-code changes belong in their own repos;
   a BIP submission belongs in `bitcoin/bips` and only after mailing-list
   vetting (see [`docs/launch-checklist.md`](docs/launch-checklist.md)).
   Authors never self-assign a BIP number.
3. **Understand what you submit.** If you use AI tools, disclose it and be
   able to explain the change in your own words; the named contributor is
   responsible for correctness (consistent with Bitcoin Core's AI policy).
4. **No secrets, ever.** Never include seeds, keys, xpubs, or identifying
   wallet data in issues, PRs, test vectors, or receipts. MSE-1 check
   `MSE-ERR-LEAK-*` exists precisely because of this rule.
5. **Small, focused PRs.** One idea per PR. Title format: `area: summary`
   (areas: `spec`, `proto`, `tests`, `research`, `docs`, `formal`).
   Describe *what* changed and *why*, link related discussion, and state
   how you tested it. Do not `@`-mention users in the PR body (use a
   follow-up comment) — same etiquette as bitcoin/bitcoin.
6. **Every claim needs a test.** Security-affecting changes must add or
   update adversarial vectors in [`prototype/`](prototype/) and regenerate
   [`test-vectors/vectors.json`](test-vectors/vectors.json). A change that
   only edits prose must say so.

## Development

```bash
cd prototype
python3 -m unittest test_qmigrate -v
python3 ../formal-model/model_check.py
python3 generate_vectors.py && git diff --exit-code ../test-vectors/
```

Prototype code is Python 3 standard library only, must stay dependency-free,
and its toy signatures must remain clearly labelled simulation-only.

## Review language

Following Bitcoin Core convention, reviewers may use `ACK` / `Concept ACK` /
`NACK` (with reasons — a NACK without rationale may be disregarded). After
conceptual agreement, code review distinguishes "tested the code" from
"reviewed, looks OK". Patience is expected: maintainers and expert reviewers
are volunteers; give review to others while waiting for yours.

## Licensing

Code: MIT (`LICENSE`). Documentation: CC BY 4.0. BIP draft text:
BSD-2-Clause (acceptable licence under BIP-2 for the BIPs repository).
By contributing, you license your contribution under these terms.
