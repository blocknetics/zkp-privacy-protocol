use anchor_lang::prelude::*;

use crate::errors::ZkpError;
use crate::events::CredentialRevoked;
use crate::state::*;

/// Revoke a credential by marking its nullifier as used.
/// Authority-only operation — prevents future proof submissions
/// with this nullifier.
pub fn handler(ctx: Context<RevokeCredential>, nullifier: [u8; 32]) -> Result<()> {
    let config = &ctx.accounts.config;
    require!(
        ctx.accounts.authority.key() == config.authority,
        ZkpError::Unauthorized
    );

    let registry = &mut ctx.accounts.registry;

    // Check if already revoked
    require!(
        !registry.is_nullifier_used(&nullifier),
        ZkpError::ProofAlreadyUsed
    );

    // Check capacity
    require!(
        (registry.nullifier_count as usize) < MAX_NULLIFIERS,
        ZkpError::RegistryFull
    );

    registry.add_nullifier(nullifier);

    let clock = Clock::get()?;
    emit!(CredentialRevoked {
        authority: ctx.accounts.authority.key(),
        nullifier,
        timestamp: clock.unix_timestamp,
    });

    Ok(())
}

#[derive(Accounts)]
pub struct RevokeCredential<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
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
}
