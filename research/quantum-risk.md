# Quantum Risk Model for Bitcoin (informational summary)

## Exposure classes (terminology follows BIP-360)

- **Long exposure:** a public key sits on-chain indefinitely where a CRQC
  (cryptographically relevant quantum computer) can work on it at leisure —
  P2PK outputs (public key in the locking script from day one), reused
  addresses (key exposed by the first spend), P2TR key-path outputs (tweaked
  pubkey is the output), spent scripts revealing keys, leaked xpubs/descriptors.
- **Short exposure:** the key is revealed only in a mempool transaction;
  the attacker must derive the private key and race the owner to confirmation.
  Requires a much faster CRQC; considered later than long exposure.
- **Never exposed:** hash-locked outputs never spent from and never reused
  (e.g. untouched P2PKH/P2WPKH) — safe from Shor until spent, at which point
  short-exposure risk applies.

## Scale (as reported in cited sources, verify before reuse)

- BIP-361 (Mar 2026): >34% of BTC has a revealed pubkey on-chain.
- Hourglass authors: ~1.7M BTC in P2PK outputs; ~34k addresses.
- BitMEX freeze analysis (UTXO-set snapshot): P2WPKH 8.01M, P2PKH 4.71M,
  P2SH 4.05M, P2WSH 1.30M, P2PK 1.72M, Taproot 0.20M BTC.
These figures are third-party snapshots with different methodologies; this
project quotes them only to size the problem, never as inputs to MSE-1
(MSE-1 is per-UTXO and needs no statistics).

## What breaks, what doesn't

- **Breaks (Shor):** ECDSA/Schnorr on secp256k1 — private-key recovery from
  an exposed public key. Affects user authorization, not mining (PoW uses
  SHA-256; Grover gives only a quadratic speedup, handled by hashrate
  economics).
- **Degrades:** SHA-256 collision resistance 256→128 bits under Grover —
  still adequate for commitments/Merkle trees; hash-based signatures rely
  on this remaining true (§5.3 of the paper: parameters must still be
  reviewed, not assumed).
- **Doesn't directly break:** hash-locked unspent outputs (above), the
  ledger, issuance schedule, or UTXO ownership history.

## Attacker economics

A covert quantum attacker need not dump coins — slow, deniable extraction
from reused/exposed keys is possible, which is precisely why "we'll notice
Q-Day and react" is not a plan, and why migration safety must be engineered
*before* a credible CRQC exists. Conversely, no concrete attack on
secp256k1 is publicly known as of 15 Dec 2026; the 3 Dec 2026 developer
statement and the 2 Dec US statement explicitly do not claim one. Q-Migrate
plans for capability timelines, not panic dates.
