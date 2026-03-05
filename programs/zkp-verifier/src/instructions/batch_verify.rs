use anchor_lang::prelude::*;

use crate::errors::ZkpError;
use crate::events::BatchVerified;
use crate::state::*;
use crate::verifier::Groth16Verifier;

/// Batch verify multiple proofs in a single transaction.
/// More cost-efficient than individual verify calls.
/// Maximum of 4 proofs per batch.
pub fn handler(
    ctx: Context<BatchVerify>,
    proofs: Vec<ProofData>,
    public_inputs_list: Vec<Vec<u8>>,
    merkle_root: [u8; 32],
) -> Result<()> {
    let config = &ctx.accounts.config;
    require!(!config.is_paused, ZkpError::ProtocolPaused);
    require!(!proofs.is_empty(), ZkpError::InvalidPublicInputs);
    require!(proofs.len() <= MAX_BATCH_SIZE, ZkpError::BatchTooLarge);
    require!(
        proofs.len() == public_inputs_list.len(),
        ZkpError::InvalidPublicInputs
    );

    let merkle_store = &ctx.accounts.merkle_store;
    let vk = &ctx.accounts.verifying_key;

    // Check Merkle root
    require!(
        merkle_store.is_valid_root(&merkle_root),
        ZkpError::InvalidMerkleRoot
    );

    let registry = &mut ctx.accounts.registry;

    // Verify each proof
    for (i, proof) in proofs.iter().enumerate() {
        // Check nullifier
        require!(
            !registry.is_nullifier_used(&proof.nullifier),
            ZkpError::ProofAlreadyUsed
        );

        // Check capacity
        require!(
            (registry.nullifier_count as usize) < MAX_NULLIFIERS,
            ZkpError::RegistryFull
        );

        // Verify proof
        let vk_slice = &vk.data[..(vk.data_len as usize)];
        let valid = Groth16Verifier::verify(
            proof,
            &public_inputs_list[i],
            vk_slice,
            &vk.hash,
        );
        require!(valid, ZkpError::InvalidProof);

        // Record nullifier
        registry.add_nullifier(proof.nullifier);
    }

    // Update stats
    let config = &mut ctx.accounts.config;
    config.total_verifications += proofs.len() as u64;

    let clock = Clock::get()?;
    emit!(BatchVerified {
        user: ctx.accounts.signer.key(),
        proof_count: proofs.len() as u8,
        timestamp: clock.unix_timestamp,
    });

    Ok(())
}

#[derive(Accounts)]
pub struct BatchVerify<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,

    #[account(
        mut,
        seeds = [b"config"],
        bump = config.bump
    )]
    pub config: Account<'info, ProtocolConfig>,

    #[account(
        mut,
        seeds = [b"registry"],
        bump = registry.bump
    )]
    pub registry: Box<Account<'info, CredentialRegistry>>,

    #[account(
        seeds = [b"merkle-store"],
        bump = merkle_store.bump
    )]
    pub merkle_store: Box<Account<'info, MerkleTreeStore>>,

    #[account(
        seeds = [b"verifying-key"],
        bump = verifying_key.bump
    )]
    pub verifying_key: Box<Account<'info, VerifyingKeyAccount>>,
}
