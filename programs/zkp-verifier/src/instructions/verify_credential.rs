use anchor_lang::prelude::*;

use crate::errors::ZkpError;
use crate::events::CredentialVerified;
use crate::state::*;
use crate::verifier::Groth16Verifier;

/// Verify a ZK-SNARK proof on-chain.
///
/// Steps:
/// 1. Check protocol is not paused
/// 2. Check nullifier hasn't been used
/// 3. Check Merkle root is valid
/// 4. Verify the Groth16 proof
/// 5. Record the nullifier
/// 6. Emit event
pub fn handler(
    ctx: Context<VerifyCredential>,
    proof: ProofData,
    public_inputs: Vec<u8>,
    merkle_root: [u8; 32],
) -> Result<()> {
    let config = &ctx.accounts.config;
    require!(!config.is_paused, ZkpError::ProtocolPaused);
    require!(!public_inputs.is_empty(), ZkpError::InvalidPublicInputs);

    let registry = &ctx.accounts.registry;
    let merkle_store = &ctx.accounts.merkle_store;
    let vk = &ctx.accounts.verifying_key;

    // 1. Check nullifier hasn't been used
    require!(
        !registry.is_nullifier_used(&proof.nullifier),
        ZkpError::ProofAlreadyUsed
    );

    // 2. Check Merkle root is valid (current or recent)
    require!(
        merkle_store.is_valid_root(&merkle_root),
        ZkpError::InvalidMerkleRoot
    );

    // 3. Registry must have capacity
    require!(
        (registry.nullifier_count as usize) < MAX_NULLIFIERS,
        ZkpError::RegistryFull
    );

    // 4. Verify the Groth16 proof
    let vk_slice = &vk.data[..(vk.data_len as usize)];
    let valid = Groth16Verifier::verify(
        &proof,
        &public_inputs,
        vk_slice,
        &vk.hash,
    );
    require!(valid, ZkpError::InvalidProof);

    // 5. Record nullifier
    let registry = &mut ctx.accounts.registry;
    registry.add_nullifier(proof.nullifier);

    // 6. Update stats
    let config = &mut ctx.accounts.config;
    config.total_verifications += 1;

    let clock = Clock::get()?;
    emit!(CredentialVerified {
        user: ctx.accounts.signer.key(),
        nullifier: proof.nullifier,
        merkle_root,
        timestamp: clock.unix_timestamp,
    });

    Ok(())
}

#[derive(Accounts)]
pub struct VerifyCredential<'info> {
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
