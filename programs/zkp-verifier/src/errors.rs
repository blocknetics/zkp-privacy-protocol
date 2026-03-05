use anchor_lang::prelude::*;

/// Custom errors for the ZKP Privacy Protocol.
#[error_code]
pub enum ZkpError {
    #[msg("The submitted proof is invalid")]
    InvalidProof,

    #[msg("This proof has already been used (nullifier exists)")]
    ProofAlreadyUsed,

    #[msg("The provided Merkle root is not recognized")]
    InvalidMerkleRoot,

    #[msg("Protocol is currently paused")]
    ProtocolPaused,

    #[msg("Caller is not authorized for this operation")]
    Unauthorized,

    #[msg("The verifying key data is invalid")]
    InvalidVerifyingKey,

    #[msg("Credential registry is full")]
    RegistryFull,

    #[msg("Batch size exceeds maximum allowed")]
    BatchTooLarge,

    #[msg("Public inputs are malformed or invalid")]
    InvalidPublicInputs,

    #[msg("Credential commitment is invalid (zero hash)")]
    InvalidCommitment,

    #[msg("Protocol is not paused")]
    ProtocolNotPaused,
}
