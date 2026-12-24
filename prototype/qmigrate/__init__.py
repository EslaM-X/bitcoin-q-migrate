"""Q-Migrate MSE-1 reference validator (simulation harness).

WARNING: the "signatures" here are deterministic SHA-256 MAC stand-ins used
only to exercise envelope logic in tests. They are NOT ECDSA/Schnorr and NOT
post-quantum signatures. Never use this package with real funds or real keys.
"""

from .mse import (
    ALLOWED_ALGORITHMS,
    POLICY_RANK,
    ChainContext,
    Destination,
    MigrationIntent,
    MSEValidator,
    MSEError,
    QMRReceipt,
    SourceUTXO,
    StatefulSignerState,
    StateMachine,
    State,
    SignerAttestation,
    evaluate_attestation_sequence,
    canonical_destination_commitment,
    toy_sign,
    toy_verify,
)

__all__ = [
    "ALLOWED_ALGORITHMS", "POLICY_RANK", "ChainContext", "Destination",
    "MigrationIntent", "MSEValidator", "MSEError", "QMRReceipt",
    "SourceUTXO", "StatefulSignerState", "StateMachine", "State",
    "SignerAttestation", "evaluate_attestation_sequence",
    "canonical_destination_commitment", "toy_sign", "toy_verify",
]
