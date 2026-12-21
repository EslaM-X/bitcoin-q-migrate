"""MSE-1 Migration Safety Envelope — reference validator (stdlib only).

Implements specification/mse-1.md and specification/qmr-format.md.

Simulation note: authorisation is modelled with SHA-256 MACs over a
sighash-like digest that covers the source outpoint AND every output, so the
destination-substitution and replay properties under test behave as they
would with real Bitcoin sighash (which also commits to all outputs). Nothing
here is production cryptography.
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
from dataclasses import dataclass, field
from enum import Enum

# --------------------------------------------------------------------------
# Registries
# --------------------------------------------------------------------------

# Fail-closed algorithm registry (MSE-1 section 5). An algorithm not listed
# here — or below its minimum version — MUST be rejected. Listing a name is
# NOT an endorsement: every entry still requires independent cryptographic
# review and fixed parameters before any consensus use.
ALLOWED_ALGORITHMS: dict[str, dict] = {
    "SLH-DSA-128s":  {"min_version": 1, "stateful": False, "family": "hash"},
    "SLH-DSA-128f":  {"min_version": 1, "stateful": False, "family": "hash"},
    "ML-DSA-65":     {"min_version": 1, "stateful": False, "family": "lattice"},
    "SHRINCS":       {"min_version": 1, "stateful": True,  "family": "hash"},
    "SHRIMPS":       {"min_version": 1, "stateful": True,  "family": "hash"},
}

POLICY_CLASSICAL = "CLASSICAL_ONLY"
POLICY_HYBRID = "HYBRID_AND"      # classical AND post-quantum
POLICY_PQ = "PQ_ONLY"
# Monotonicity lattice for MSE-1 section 4. Rank is a *downgrade detector*,
# not a claim that HYBRID_AND is universally "better" than PQ_ONLY: hybrid
# adds classical-defence-in-depth but adds a loss-of-key failure mode.
POLICY_RANK = {POLICY_CLASSICAL: 0, POLICY_HYBRID: 1, POLICY_PQ: 2}
ALLOWED_TRANSITIONS = {
    POLICY_CLASSICAL: {POLICY_CLASSICAL, POLICY_HYBRID, POLICY_PQ},
    # HYBRID_AND -> PQ_ONLY is NOT a monotonic transition (see MSE-1 sec.4):
    # if the PQ scheme fails while the classical scheme holds, HYBRID_AND
    # still requires the classical signature; PQ_ONLY drops that protection.
    # It is allowed only as an explicit policy change (intent flag + stated
    # threat model), enforced in MSEValidator check 3.
    POLICY_HYBRID: {POLICY_HYBRID},
    POLICY_PQ: {POLICY_PQ},
}

# Byte-order rule (mailing-list feedback, Dec 2026): ALL 32-byte QMR hash
# fields (0x02 genesis, 0x03 source txid, 0x09 txid, 0x0B confirming block)
# use INTERNAL byte order (serialized header order). RPC display hex from
# getblockhash / getrawtransaction must be REVERSED byte-wise before use.
MAINNET_GENESIS_DISPLAY = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
MAINNET_GENESIS = bytes.fromhex(MAINNET_GENESIS_DISPLAY)[::-1].hex()  # internal order
REGTEST_GENESIS = hashlib.sha256(b"qmigrate-sim-regtest-genesis").hexdigest()

FORBIDDEN_EVIDENCE_KEYS = {
    "seed", "mnemonic", "private_key", "privkey", "xpriv", "seed_phrase",
    "entropy", "backup_phrase", "master_key",
}


def toy_sign(secret: bytes, digest: bytes) -> bytes:
    """Simulation-only MAC. NOT a signature scheme."""
    return _hmac.new(secret, digest, hashlib.sha256).digest()


def toy_verify(secret: bytes, digest: bytes, sig: bytes) -> bool:
    return _hmac.compare_digest(toy_sign(secret, digest), sig)


def _sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _lp(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + len(value).to_bytes(2, "big") + value


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class SourceUTXO:
    txid: bytes            # internal byte order, 32 bytes
    vout: int
    amount_sats: int
    script_type: str       # p2pk, p2pkh, p2wpkh, p2tr, ...
    policy: str = POLICY_CLASSICAL


@dataclass(frozen=True)
class Destination:
    script_pubkey: bytes
    amount_sats: int
    policy: str
    algo_id: str
    algo_version: int


@dataclass(frozen=True)
class ChainContext:
    network: str                     # "mainnet" | "testnet" | "regtest" | "signet"
    genesis_hash: bytes              # binds receipts to one chain (anti-replay)
    current_height: int


@dataclass
class StatefulSignerState:
    """Stateful-signer interlock inputs (MSE-1 section 6)."""
    counter: int = 0                 # counter value this signature consumes
    last_seen_counter: int = -1      # highest counter durably recorded
    budget: int = 1 << 32            # max signatures for this key
    device_restored: bool = False    # seed loaded into a NEW device
    path: str = "compact"            # "compact" (stateful) | "fallback" (stateless)
    reserved_before_release: bool = True  # counter durably reserved BEFORE signature release
    sibling_restored: bool = False   # a second device restored/cloned from same backup may exist


@dataclass
class MigrationIntent:
    intent_id: bytes                 # 32-byte unique, single-use identifier
    source: SourceUTXO
    destination: Destination
    fee_sats: int
    context: ChainContext
    expires_at_height: int
    classical_secret: bytes = field(repr=False, default=b"")
    pq_secret: bytes = field(repr=False, default=b"")
    signer_state: StatefulSignerState | None = None
    evidence_extra: dict = field(default_factory=dict)  # must never hold secrets
    # HYBRID_AND -> PQ_ONLY only (mailing-list feedback): explicit owner
    # action under a stated threat model; NOT a monotonic transition.
    explicit_policy_change: bool = False
    policy_change_threat_model: str = ""


def canonical_destination_commitment(dest: Destination) -> bytes:
    """SHA256 over destination script+amount+policy+algo (MSE-1 section 3)."""
    return _sha(
        b"QMDEST1"
        + len(dest.script_pubkey).to_bytes(2, "big") + dest.script_pubkey
        + dest.amount_sats.to_bytes(8, "big")
        + dest.policy.encode() + b"|"
        + dest.algo_id.encode() + b"|"
        + dest.algo_version.to_bytes(2, "big")
    )


def sighash_like(intent: MigrationIntent, dest_override: Destination | None = None) -> bytes:
    """Digest covering source AND outputs — mirrors Bitcoin sighash scope."""
    d = dest_override or intent.destination
    return _sha(
        b"QMSIGHASH1"
        + intent.source.txid + intent.source.vout.to_bytes(4, "big")
        + d.script_pubkey + d.amount_sats.to_bytes(8, "big")
        + intent.fee_sats.to_bytes(8, "big")
        + intent.intent_id
    )


@dataclass
class Authorizations:
    classical_valid: bool = False
    pq_valid: bool = False


def make_authorizations(intent: MigrationIntent,
                        dest_override: Destination | None = None,
                        sign_classical: bool = True,
                        sign_pq: bool = True) -> Authorizations:
    digest = sighash_like(intent, dest_override)
    d = dest_override or intent.destination
    out = Authorizations()
    if sign_classical:
        out.classical_valid = toy_verify(intent.classical_secret, digest,
                                         toy_sign(intent.classical_secret, digest))
    if d.policy in (POLICY_HYBRID, POLICY_PQ) and sign_pq:
        out.pq_valid = toy_verify(intent.pq_secret, digest,
                                  toy_sign(intent.pq_secret, digest))
    return out


# --------------------------------------------------------------------------
# MSE-1 validator
# --------------------------------------------------------------------------

@dataclass
class MSEError:
    code: str
    check: str
    detail: str


@dataclass
class MSEResult:
    passed: bool
    errors: list[MSEError] = field(default_factory=list)
    checks: dict[str, bool] = field(default_factory=dict)

    def codes(self) -> list[str]:
        return [e.code for e in self.errors]


class MSEValidator:
    """Stateful across calls only to remember consumed intent IDs (replay)."""

    def __init__(self) -> None:
        self._seen_intents: set[bytes] = set()

    def evaluate(self, intent: MigrationIntent, auth: Authorizations,
                 signed_destination: Destination | None = None) -> MSEResult:
        res = MSEResult(passed=True)

        def fail(check: str, code: str, detail: str) -> None:
            res.passed = False
            res.checks[check] = False
            res.errors.append(MSEError(code, check, detail))

        src, dst = intent.source, intent.destination

        # 1. Ownership authorisation over the source UTXO.
        ok = auth.classical_valid or src.policy == POLICY_CLASSICAL and auth.classical_valid
        res.checks["ownership"] = bool(ok)
        if not ok:
            fail("ownership", "MSE-ERR-OWN-01",
                 "no valid authorisation for the source UTXO")

        # 2. Destination binding: what was signed == what the owner intended.
        signed_dest = signed_destination or dst
        binding_ok = (canonical_destination_commitment(signed_dest)
                      == canonical_destination_commitment(dst))
        res.checks["binding"] = binding_ok
        if not binding_ok:
            fail("binding", "MSE-ERR-BIND-01",
                 "signed destination differs from intended destination "
                 "(destination substitution)")

        # 3. Policy monotonicity: no silent downgrade. HYBRID_AND -> PQ_ONLY
        # is NOT monotonic (PQ_ONLY drops the classical co-requirement that
        # still protects if the PQ scheme fails); it is an explicit policy
        # change requiring an explicit owner action + stated threat model.
        mono_ok = dst.policy in ALLOWED_TRANSITIONS.get(src.policy, set())
        explicit_case = (src.policy == POLICY_HYBRID and dst.policy == POLICY_PQ)
        explicit_ok = bool(intent.explicit_policy_change
                           and intent.policy_change_threat_model.strip())
        res.checks["explicit_policy_change"] = explicit_ok if explicit_case else True
        res.checks["policy_monotonicity"] = mono_ok or (explicit_case and explicit_ok)
        if explicit_case and not explicit_ok:
            fail("policy_monotonicity", "MSE-ERR-POL-03",
                 "HYBRID_AND -> PQ_ONLY is an explicit policy change, not a "
                 "monotonic transition: requires explicit owner action and a "
                 "stated threat model")
        elif not mono_ok and not explicit_case:
            fail("policy_monotonicity", "MSE-ERR-POL-01",
                 f"forbidden downgrade {src.policy} -> {dst.policy}")

        # 4. Hybrid policy completeness.
        hy_ok = True
        if dst.policy == POLICY_HYBRID:
            hy_ok = auth.classical_valid and auth.pq_valid
        elif dst.policy == POLICY_PQ:
            hy_ok = auth.pq_valid or auth.classical_valid  # migration spend may be classical-signed
            if not auth.pq_valid and signed_destination is not None:
                hy_ok = False
        res.checks["hybrid_completeness"] = hy_ok
        if not hy_ok:
            fail("hybrid_completeness", "MSE-ERR-POL-02",
                 "HYBRID_AND requires both classical and PQ authorisation")

        # 5. PQ algorithm registry (fail closed).
        algo = ALLOWED_ALGORITHMS.get(dst.algo_id)
        pq_ok = True
        if dst.policy != POLICY_CLASSICAL:
            if algo is None:
                pq_ok = False
                fail("pq_algorithm", "MSE-ERR-ALG-01",
                     f"algorithm {dst.algo_id!r} not in registry (fail closed)")
            elif dst.algo_version < algo["min_version"]:
                pq_ok = False
                fail("pq_algorithm", "MSE-ERR-ALG-02",
                     f"algorithm version {dst.algo_version} below minimum "
                     f"{algo['min_version']}")
        res.checks["pq_algorithm"] = pq_ok

        # 6. Stateful-signer interlock.
        sf_ok = True
        if algo and algo["stateful"] and intent.signer_state is not None:
            st = intent.signer_state
            if st.counter <= st.last_seen_counter:
                sf_ok = False
                fail("stateful_signer", "MSE-ERR-STF-01",
                     "signer counter rollback / reuse detected")
            elif st.counter >= st.budget:
                sf_ok = False
                fail("stateful_signer", "MSE-ERR-STF-02",
                     "signing budget exhausted")
            elif st.device_restored and st.path == "compact":
                sf_ok = False
                fail("stateful_signer", "MSE-ERR-STF-03",
                     "restored device must use the stateless fallback path, "
                     "never the compact stateful path")
            elif st.path == "compact" and not st.reserved_before_release:
                sf_ok = False
                fail("stateful_signer", "MSE-ERR-STF-04",
                     "counter must be durably reserved BEFORE signature "
                     "release; if durability across power loss is uncertain, "
                     "use the stateless fallback path")
            elif st.path == "compact" and st.sibling_restored:
                sf_ok = False
                fail("stateful_signer", "MSE-ERR-STF-05",
                     "a sibling device restored/cloned from the same backup "
                     "may reuse signer state; compact path unsafe without "
                     "proof of uniqueness - use the stateless fallback path")
        res.checks["stateful_signer"] = sf_ok

        # 7. Replay / context: single-use intent, right chain, not expired.
        rp_ok = True
        if intent.intent_id in self._seen_intents:
            rp_ok = False
            fail("replay_context", "MSE-ERR-RPL-01", "intent ID already consumed (replay)")
        elif intent.context.current_height > intent.expires_at_height:
            rp_ok = False
            fail("replay_context", "MSE-ERR-RPL-02", "intent expired")
        res.checks["replay_context"] = rp_ok

        # 8. Amounts: destination + fee must be fundable by the source.
        amt_ok = 0 < dst.amount_sats and dst.amount_sats + intent.fee_sats <= src.amount_sats
        res.checks["amounts"] = amt_ok
        if not amt_ok:
            fail("amounts", "MSE-ERR-AMT-01",
                 "destination amount + fee exceeds source amount (or non-positive)")

        # 9. No secret leakage into evidence/receipt material.
        leak_ok = not (set(intent.evidence_extra) & FORBIDDEN_EVIDENCE_KEYS)
        res.checks["no_secret_leakage"] = leak_ok
        if not leak_ok:
            fail("no_secret_leakage", "MSE-ERR-LEAK-01",
                 "evidence contains a forbidden secret-bearing field")

        if res.passed:
            self._seen_intents.add(intent.intent_id)
        return res

    def evaluate_on_chain(self, intent: MigrationIntent, auth: Authorizations,
                          genesis_hash: bytes) -> MSEResult:
        """Post-confirmation audit: same envelope plus chain binding."""
        if genesis_hash != intent.context.genesis_hash:
            r = MSEResult(passed=False)
            r.checks["chain_binding"] = False
            r.errors.append(MSEError("MSE-ERR-RPL-03", "chain_binding",
                                     "genesis hash mismatch (cross-network replay)"))
            return r
        return self.evaluate(intent, auth)


# --------------------------------------------------------------------------
# QMR — Quantum Migration Receipt (specification/qmr-format.md)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class QMRReceipt:
    version: int                 # 2 (v2 adds field 0x0B; see qmr-format.md)
    genesis_hash: bytes          # 32
    source_txid: bytes           # 32
    source_vout: int
    destination_commitment: bytes  # 32, canonical_destination_commitment()
    policy_id: str
    algo_id: str
    algo_version: int
    txid: bytes                  # 32, migration transaction
    block_height: int
    confirm_block_hash: bytes    # 32, internal byte order; block the wallet observed

    def canonical_encode(self) -> bytes:
        return b"".join([
            _lp(0x01, bytes([self.version])),
            _lp(0x02, self.genesis_hash),
            _lp(0x03, self.source_txid),
            _lp(0x04, self.source_vout.to_bytes(4, "big")),
            _lp(0x05, self.destination_commitment),
            _lp(0x06, self.policy_id.encode()),
            _lp(0x07, self.algo_id.encode()),
            _lp(0x08, self.algo_version.to_bytes(2, "big")),
            _lp(0x09, self.txid),
            _lp(0x0A, self.block_height.to_bytes(4, "big")),
            _lp(0x0B, self.confirm_block_hash),
        ])

    def qmr_hash(self) -> bytes:
        """QMRHash = SHA256("QMR2" || CanonicalEncode(E)) for v2 receipts."""
        return _sha(b"QMR2" + self.canonical_encode())

    def verify(self, expected_hash: bytes) -> bool:
        if self.version != 2:  # reject v1 (QMR1 domain) and any other version
            return False
        return _hmac.compare_digest(self.qmr_hash(), expected_hash)


def build_receipt(intent: MigrationIntent, txid: bytes, block_height: int,
                  confirm_block_hash: bytes) -> QMRReceipt:
    return QMRReceipt(
        version=2,
        genesis_hash=intent.context.genesis_hash,
        source_txid=intent.source.txid,
        source_vout=intent.source.vout,
        destination_commitment=canonical_destination_commitment(intent.destination),
        policy_id=intent.destination.policy,
        algo_id=intent.destination.algo_id,
        algo_version=intent.destination.algo_version,
        txid=txid,
        block_height=block_height,
        confirm_block_hash=confirm_block_hash,
    )


# --------------------------------------------------------------------------
# Lifecycle state machine (specification/state-machine.md)
# --------------------------------------------------------------------------

class State(Enum):
    DISCOVERED = "DISCOVERED"
    PREPARED = "PREPARED"
    AUTHORIZED = "AUTHORIZED"
    BROADCAST = "BROADCAST"
    CONFIRMED = "CONFIRMED"
    VERIFIED = "VERIFIED"
    RECONCILED = "RECONCILED"
    REJECTED = "REJECTED"
    UNKNOWN = "UNKNOWN"
    CONFLICTED = "CONFLICTED"


TRANSITIONS: dict[State, dict[str, State]] = {
    State.DISCOVERED: {"prepare": State.PREPARED, "invalid_signature": State.REJECTED},
    State.PREPARED: {"authorize_ok": State.AUTHORIZED, "invalid_signature": State.REJECTED},
    State.AUTHORIZED: {"broadcast": State.BROADCAST, "invalid_signature": State.REJECTED,
                       "unconfirmed_timeout": State.UNKNOWN},
    State.BROADCAST: {"confirmed": State.CONFIRMED, "competing_spend": State.CONFLICTED,
                      "unconfirmed_timeout": State.UNKNOWN},
    State.CONFIRMED: {"verify_ok": State.VERIFIED, "competing_spend": State.CONFLICTED,
                      "verify_failed_unknown": State.UNKNOWN,
                      "reorg_orphaned": State.UNKNOWN,
                      "reorg_competing_confirmed": State.CONFLICTED,
                      "reorg_replaced_with_tx": State.UNKNOWN},
    State.VERIFIED: {"reconcile_ok": State.RECONCILED, "reconcile_mismatch": State.UNKNOWN,
                     "reorg_orphaned": State.UNKNOWN,
                     "reorg_competing_confirmed": State.CONFLICTED,
                     "reorg_replaced_with_tx": State.UNKNOWN},
    State.UNKNOWN: {"confirmed": State.CONFIRMED, "still_unknown": State.UNKNOWN,
                    "competing_spend": State.CONFLICTED},
    # RECONCILED is NOT terminal: a reorg can orphan the confirming block.
    # The receipt is retained for audit; completion is withdrawn to UNKNOWN
    # (or CONFLICTED if a competing spend is confirmed), and re-confirmation
    # requires fresh verification and a fresh receipt. Key retirement is a
    # separate explicit recovery-policy decision, never implied by RECONCILED.
    # reorg_replaced_with_tx: replacement block at the same height DOES
    # contain the migration tx, but the A-receipt is stale (0x0B changed):
    # withdraw to UNKNOWN and re-verify/re-reconcile with a fresh receipt
    # bound to the new confirming block.
    State.RECONCILED: {"reorg_orphaned": State.UNKNOWN,
                       "reorg_competing_confirmed": State.CONFLICTED,
                       "reorg_replaced_with_tx": State.UNKNOWN},
    State.REJECTED: {},
    State.CONFLICTED: {},
}


class StateMachine:
    def __init__(self) -> None:
        self.state = State.DISCOVERED
        self.history: list[str] = [self.state.value]

    def fire(self, event: str) -> State:
        nxt = TRANSITIONS[self.state].get(event)
        if nxt is None:
            raise ValueError(
                f"illegal transition {self.state.value} --{event}--> (undefined)")
        self.state = nxt
        self.history.append(f"{event} -> {nxt.value}")
        return self.state

    def can(self, event: str) -> bool:
        return event in TRANSITIONS[self.state]


# --------------------------------------------------------------------------
# Signer attestation (specification/signer-attestation.md)
# Coordinator-verifiable evidence per stateful signature. Attestation alone
# does NOT prove a cloned device cannot reuse state (see spec); it makes
# rollback and cross-device counter collisions DETECTABLE by a coordinator
# that has seen the device's previous attestations.
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class SignerAttestation:
    device_id: bytes                 # 32, stable per-device identifier
    counter: int                     # counter value this signature consumes
    last_seen_counter: int           # durable high-water mark before signing
    restored: bool
    sibling_restored: bool
    reserved_before_release: bool
    path: str                        # "compact" | "fallback"
    algo_id: str

    def canonical_encode(self) -> bytes:
        flags = ((1 << 0) if self.restored else 0) | ((1 << 1) if self.sibling_restored else 0) \
            | ((1 << 2) if self.reserved_before_release else 0)
        return b"".join([
            _lp(0x01, self.device_id),
            _lp(0x02, self.counter.to_bytes(8, "big")),
            _lp(0x03, self.last_seen_counter.to_bytes(8, "big")),
            _lp(0x04, bytes([flags])),
            _lp(0x05, self.path.encode()),
            _lp(0x06, self.algo_id.encode()),
        ])

    def attestation_hash(self) -> bytes:
        return _sha(b"QMATT1" + self.canonical_encode())


def evaluate_attestation_sequence(atts: list[SignerAttestation]) -> list[str]:
    """Coordinator checks over an ordered attestation sequence.

    Returns error codes (empty = pass): ATT-01 counter rollback within an
    attestation, ATT-02 compact after restore, ATT-03 compact without
    durable reservation, ATT-04 compact with possible sibling restore,
    ATT-05 same counter presented by two different devices (clone reuse),
    ATT-06 per-device sequence counter not strictly increasing.
    The stateless fallback path is exempt from ATT-02..04.
    """
    errors: list[str] = []
    seen_counter_device: dict[int, bytes] = {}
    last_by_device: dict[bytes, int] = {}
    for a in atts:
        if a.path == "compact":
            if a.counter <= a.last_seen_counter:
                errors.append("MSE-ERR-ATT-01")
            if a.restored:
                errors.append("MSE-ERR-ATT-02")
            if not a.reserved_before_release:
                errors.append("MSE-ERR-ATT-03")
            if a.sibling_restored:
                errors.append("MSE-ERR-ATT-04")
            prev = last_by_device.get(a.device_id)
            if prev is not None and a.counter <= prev:
                errors.append("MSE-ERR-ATT-06")
            last_by_device[a.device_id] = a.counter
            owner = seen_counter_device.get(a.counter)
            if owner is not None and owner != a.device_id:
                errors.append("MSE-ERR-ATT-05")
            seen_counter_device[a.counter] = a.device_id
    return errors
