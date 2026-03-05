use anchor_lang::prelude::*;

pub mod errors;
pub mod events;
pub mod instructions;
pub mod state;
pub mod verifier;

use instructions::*;
use state::ProofData;

declare_id!("F8AF1x2PcJvTwXNp1Ahr3ukRBsdtKTLmm43qf3Vf2toz");

/// ZKP Privacy Protocol — Zero-Knowledge Credential Verification on Solana
///
/// Features:
/// - On-chain Groth16 proof verification
/// - Private credential attestation via ZK-SNARKs
/// - Merkle tree commitment tracking
/// - Nullifier-based double-spend prevention
/// - Multi-proof batch verification
/// - Emergency pause/unpause
#[program]
pub mod zkp_verifier {
    use super::*;

    /// Initialize the protocol with a verifying key.
    pub fn initialize(ctx: Context<Initialize>, vk_data: Vec<u8>) -> Result<()> {
        instructions::initialize::handler(ctx, vk_data)
    }

    /// Add a credential commitment to the Merkle tree.
    pub fn add_credential(ctx: Context<AddCredential>, commitment: [u8; 32]) -> Result<()> {
        instructions::add_credential::handler(ctx, commitment)
    }

    /// Verify a ZK-SNARK proof on-chain.
    pub fn verify_credential(
        ctx: Context<VerifyCredential>,
        proof: ProofData,
        public_inputs: Vec<u8>,
        merkle_root: [u8; 32],
    ) -> Result<()> {
        instructions::verify_credential::handler(ctx, proof, public_inputs, merkle_root)
    }

    /// Revoke a credential by marking its nullifier as used.
    pub fn revoke_credential(
        ctx: Context<RevokeCredential>,
        nullifier: [u8; 32],
    ) -> Result<()> {
        instructions::revoke_credential::handler(ctx, nullifier)
    }

    /// Update the Merkle root after off-chain batch insertions.
    pub fn update_merkle_root(
        ctx: Context<UpdateMerkleRoot>,
        new_root: [u8; 32],
    ) -> Result<()> {
        instructions::update_merkle_root::handler(ctx, new_root)
    }

    /// Batch verify multiple proofs in a single transaction.
    pub fn batch_verify(
        ctx: Context<BatchVerify>,
        proofs: Vec<ProofData>,
        public_inputs_list: Vec<Vec<u8>>,
        merkle_root: [u8; 32],
    ) -> Result<()> {
        instructions::batch_verify::handler(ctx, proofs, public_inputs_list, merkle_root)
    }

    /// Emergency: Pause the protocol.
    pub fn emergency_pause(ctx: Context<EmergencyPause>) -> Result<()> {
        instructions::emergency::handler_pause(ctx)
    }

    /// Emergency: Unpause the protocol.
    pub fn emergency_unpause(ctx: Context<EmergencyPause>) -> Result<()> {
        instructions::emergency::handler_unpause(ctx)
    }
}
