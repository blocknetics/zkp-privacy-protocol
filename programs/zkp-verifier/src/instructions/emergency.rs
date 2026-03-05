use anchor_lang::prelude::*;

use crate::errors::ZkpError;
use crate::events::ProtocolPausedEvent;
use crate::state::ProtocolConfig;

/// Toggle protocol pause state (authority-only).
/// When paused, verify_credential, batch_verify, add_credential,
/// and update_merkle_root are all blocked.
pub fn handler_pause(ctx: Context<EmergencyPause>) -> Result<()> {
    let config = &mut ctx.accounts.config;
    require!(
        ctx.accounts.authority.key() == config.authority,
        ZkpError::Unauthorized
    );
    require!(!config.is_paused, ZkpError::ProtocolPaused);

    config.is_paused = true;

    let clock = Clock::get()?;
    emit!(ProtocolPausedEvent {
        authority: ctx.accounts.authority.key(),
        paused: true,
        timestamp: clock.unix_timestamp,
    });

    Ok(())
}

/// Unpause the protocol (authority-only).
pub fn handler_unpause(ctx: Context<EmergencyPause>) -> Result<()> {
    let config = &mut ctx.accounts.config;
    require!(
        ctx.accounts.authority.key() == config.authority,
        ZkpError::Unauthorized
    );
    require!(config.is_paused, ZkpError::ProtocolNotPaused);

    config.is_paused = false;

    let clock = Clock::get()?;
    emit!(ProtocolPausedEvent {
        authority: ctx.accounts.authority.key(),
        paused: false,
        timestamp: clock.unix_timestamp,
    });

    Ok(())
}

#[derive(Accounts)]
pub struct EmergencyPause<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [b"config"],
        bump = config.bump
    )]
    pub config: Account<'info, ProtocolConfig>,
}
