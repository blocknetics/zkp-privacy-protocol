use anchor_lang::prelude::*;

use crate::errors::ZkpError;
use crate::events::CredentialAdded;
use crate::state::*;

/// Add a credential commitment to the Merkle tree.
/// Authority-only operation.
pub fn handler(ctx: Context<AddCredential>, commitment: [u8; 32]) -> Result<()> {
    let config = &ctx.accounts.config;
    require!(!config.is_paused, ZkpError::ProtocolPaused);
    require!(
        ctx.accounts.authority.key() == config.authority,
        ZkpError::Unauthorized
    );

    // Validate commitment is non-zero
    require!(commitment != [0u8; 32], ZkpError::InvalidCommitment);

    let merkle_store = &mut ctx.accounts.merkle_store;
    let leaf_index = merkle_store.leaf_count;
    merkle_store.leaf_count += 1;

    // Update config stats
    let config = &mut ctx.accounts.config;
    config.total_credentials += 1;

    let clock = Clock::get()?;
    emit!(CredentialAdded {
        authority: ctx.accounts.authority.key(),
        commitment,
        leaf_index,
        timestamp: clock.unix_timestamp,
    });

    Ok(())
}

#[derive(Accounts)]
pub struct AddCredential<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        mut,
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
}
