use anchor_lang::prelude::*;
use anchor_lang::solana_program::sysvar::rent::Rent;

use crate::errors::ZkpError;
use crate::state::*;
use crate::verifier::simple_hash;

/// Initialize the ZKP Privacy Protocol.
///
/// Creates the config, credential registry, Merkle tree store,
/// and verifying key account.
pub fn handler(ctx: Context<Initialize>, vk_data: Vec<u8>) -> Result<()> {
    require!(!vk_data.is_empty(), ZkpError::InvalidVerifyingKey);
    require!(vk_data.len() <= VK_DATA_SIZE, ZkpError::InvalidVerifyingKey);

    let vk_hash = simple_hash(&vk_data);

    // Initialize config — only set non-zero values
    let config = &mut ctx.accounts.config;
    config.authority = ctx.accounts.authority.key();
    config.vk_hash = vk_hash;
    config.bump = ctx.bumps.config;

    // Initialize registry — only set bump
    let registry = &mut ctx.accounts.registry;
    registry.bump = ctx.bumps.registry;

    // Initialize Merkle tree store — only set bump
    let merkle_store = &mut ctx.accounts.merkle_store;
    merkle_store.bump = ctx.bumps.merkle_store;

    // Initialize verifying key account with fixed-size buffer
    let vk_account = &mut ctx.accounts.verifying_key;
    vk_account.data[..vk_data.len()].copy_from_slice(&vk_data);
    vk_account.data_len = vk_data.len() as u32;
    vk_account.hash = vk_hash;
    vk_account.bump = ctx.bumps.verifying_key;

    Ok(())
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        init,
        payer = authority,
        space = 8 + ProtocolConfig::INIT_SPACE,
        seeds = [b"config"],
        bump
    )]
    pub config: Account<'info, ProtocolConfig>,

    #[account(
        init,
        payer = authority,
        space = 8 + CredentialRegistry::INIT_SPACE,
        seeds = [b"registry"],
        bump
    )]
    pub registry: Box<Account<'info, CredentialRegistry>>,

    #[account(
        init,
        payer = authority,
        space = 8 + MerkleTreeStore::INIT_SPACE,
        seeds = [b"merkle-store"],
        bump
    )]
    pub merkle_store: Box<Account<'info, MerkleTreeStore>>,

    #[account(
        init,
        payer = authority,
        space = 8 + VerifyingKeyAccount::INIT_SPACE,
        seeds = [b"verifying-key"],
        bump
    )]
    pub verifying_key: Box<Account<'info, VerifyingKeyAccount>>,

    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}
