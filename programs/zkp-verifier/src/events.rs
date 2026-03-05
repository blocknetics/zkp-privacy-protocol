use anchor_lang::prelude::*;

// ────────────────────────────────────────────────────────────────
// Protocol Events
// ────────────────────────────────────────────────────────────────

#[event]
pub struct CredentialVerified {
    pub user: Pubkey,
    pub nullifier: [u8; 32],
    pub merkle_root: [u8; 32],
    pub timestamp: i64,
}

#[event]
pub struct CredentialAdded {
    pub authority: Pubkey,
    pub commitment: [u8; 32],
    pub leaf_index: u64,
    pub timestamp: i64,
}

#[event]
pub struct CredentialRevoked {
    pub authority: Pubkey,
    pub nullifier: [u8; 32],
    pub timestamp: i64,
}

#[event]
pub struct MerkleRootUpdated {
    pub authority: Pubkey,
    pub old_root: [u8; 32],
    pub new_root: [u8; 32],
    pub timestamp: i64,
}

#[event]
pub struct BatchVerified {
    pub user: Pubkey,
    pub proof_count: u8,
    pub timestamp: i64,
}

#[event]
pub struct ProtocolPausedEvent {
    pub authority: Pubkey,
    pub paused: bool,
    pub timestamp: i64,
}
