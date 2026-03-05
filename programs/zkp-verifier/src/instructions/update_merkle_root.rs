use anchor_lang::prelude::*;

use crate::errors::ZkpError;
use crate::events::MerkleRootUpdated;
use crate::state::*;

/// Update the Merkle root after batch insertions (authority-only).
///
/// The new root should be computed off-chain after adding leaves
/// to the credential tree. The on-chain store only tracks the root
/// and a ring buffer of recent roots for delayed verification.
pub fn handler(ctx: Context<UpdateMerkleRoot>, new_root: [u8; 32]) -> Result<()> {
    let config = &ctx.accounts.config;
    require!(!config.is_paused, ZkpError::ProtocolPaused);
    require!(
        ctx.accounts.authority.key() == config.authority,
        ZkpError::Unauthorized
    );

    let merkle_store = &mut ctx.accounts.merkle_store;
    let registry = &mut ctx.accounts.registry;

    let old_root = merkle_store.current_root;

    // Push old root to history ring buffer, set new root
    merkle_store.push_root(new_root);

    // Sync the registry's merkle root too
    registry.merkle_root = new_root;

    let clock = Clock::get()?;
    emit!(MerkleRootUpdated {
        authority: ctx.accounts.authority.key(),
        old_root,
        new_root,
        timestamp: clock.unix_timestamp,
    });

    Ok(())
}

#[derive(Accounts)]
pub struct UpdateMerkleRoot<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        seeds = [b"config"],
        bump = config.bump
    )]
    pub config: Account<'info, ProtocolConfig>,

    #[account(
        mut,
        seeds = [b"merkle-store"],
        bump = merkle_store.bump
    )]
    pub merkle_store: Box<Account<'info, MerkleTreeStore>>,

    #[account(
        mut,
        seeds = [b"registry"],
        bump = registry.bump
    )]
    pub registry: Box<Account<'info, CredentialRegistry>>,
}
