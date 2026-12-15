# Draft PR description — bitcoin/bips (ONLY after mailing-list vetting, per BIP-2/3)

Title: `Add draft BIP: Post-Quantum Migration Safety Envelope (MSE-1)`

Body:

Adds a draft Informational/Applications BIP specifying MSE-1, an
algorithm-agnostic migration-safety envelope for transitioning Bitcoin UTXOs
to post-quantum authorization, plus the off-chain QMR receipt format and
lifecycle state machine.

- No consensus change; no algorithm or output type is selected.
- Companion research repository (paper v0.2, prior-art elimination, Python
  reference validator, 23 adversarial tests, deterministic vectors, BFS
  model-checker): https://github.com/EslaM-X/bitcoin-q-migrate
- Preceded by mailing-list discussion: [THREAD URL, date]
- Discussed on Delving Bitcoin: [URL]
- Composes with BIP-360/BIP-361/SHRINCS research; takes no position on
  legacy-sunset policy. `NoActivity ≠ LostOwnership` is a stated invariant.
- Licence: BSD-2-Clause (BIP text); reference code MIT.

Editors: please assign a number at your discretion; the author has not
self-assigned one. Author email in the preamble is confirmed current.
Substantive objections raised on the list and their resolutions are
summarised in the ≪Rationale≫ section of the draft.
