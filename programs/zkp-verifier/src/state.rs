use anchor_lang::prelude::*;

// ────────────────────────────────────────────────────────────────
// Protocol Configuration Account
// ────────────────────────────────────────────────────────────────

/// Maximum number of nullifiers that can be stored in a single registry.
pub const MAX_NULLIFIERS: usize = 32;

/// Maximum number of historical Merkle roots stored (ring buffer).
pub const MAX_ROOT_HISTORY: usize = 16;

/// Maximum proofs in a single batch verification.
pub const MAX_BATCH_SIZE: usize = 4;

/// Size of a Groth16 verifying key (simplified — stores hash for demo).
pub const VK_DATA_SIZE: usize = 128;

#[account]
#[derive(InitSpace)]
pub struct ProtocolConfig {
    /// Authority who can update protocol parameters
    pub authority: Pubkey,

    /// Hash of the verifying key (for integrity checks)
    pub vk_hash: [u8; 32],

    /// Whether the protocol is paused
    pub is_paused: bool,

    /// Total number of successful verifications
    pub total_verifications: u64,

    /// Total number of credentials added
    pub total_credentials: u64,

    /// Bump seed for the config PDA
    pub bump: u8,
}

// ────────────────────────────────────────────────────────────────
// Credential Registry (fixed-size nullifier set)
// ────────────────────────────────────────────────────────────────

#[account]
#[derive(InitSpace)]
pub struct CredentialRegistry {
    /// Current Merkle root of the credential tree
    pub merkle_root: [u8; 32],

    /// Number of nullifiers stored
    pub nullifier_count: u32,

    /// Nullifier set — fixed-size array of 64 entries × 32 bytes
    pub nullifiers: [[u8; 32]; MAX_NULLIFIERS],

    /// Bump seed for the registry PDA
    pub bump: u8,
}

impl CredentialRegistry {
    /// Check if a nullifier has already been used
    pub fn is_nullifier_used(&self, nullifier: &[u8; 32]) -> bool {
        for i in 0..(self.nullifier_count as usize) {
            if &self.nullifiers[i] == nullifier {
                return true;
            }
        }
        false
    }

    /// Add a nullifier to the set
    pub fn add_nullifier(&mut self, nullifier: [u8; 32]) {
        let idx = self.nullifier_count as usize;
        self.nullifiers[idx] = nullifier;
        self.nullifier_count += 1;
    }
}

// ────────────────────────────────────────────────────────────────
// Merkle Tree Store
// ────────────────────────────────────────────────────────────────

#[account]
#[derive(InitSpace)]
pub struct MerkleTreeStore {
    /// Current Merkle root
    pub current_root: [u8; 32],

    /// Number of leaves inserted
    pub leaf_count: u64,

    /// Ring buffer of recent roots (for delayed proof verification)
    pub root_history: [[u8; 32]; MAX_ROOT_HISTORY],

    /// Index into the ring buffer (next write position)
    pub root_index: u8,

    /// Bump seed for the Merkle store PDA
    pub bump: u8,
}

impl MerkleTreeStore {
    /// Check if a root is valid (current or in recent history)
    pub fn is_valid_root(&self, root: &[u8; 32]) -> bool {
        if *root == self.current_root {
            return true;
        }
        for r in self.root_history.iter() {
            if r == root {
                return true;
            }
        }
        false
    }

    /// Push a new root into the ring buffer
    pub fn push_root(&mut self, root: [u8; 32]) {
        let idx = self.root_index as usize % MAX_ROOT_HISTORY;
        self.root_history[idx] = self.current_root;
        self.current_root = root;
        self.root_index = ((self.root_index as usize + 1) % MAX_ROOT_HISTORY) as u8;
    }
}

// ────────────────────────────────────────────────────────────────
// Verifying Key Account (fixed-size)
// ────────────────────────────────────────────────────────────────

#[account]
#[derive(InitSpace)]
pub struct VerifyingKeyAccount {
    /// Serialized verifying key data (fixed-size buffer)
    pub data: [u8; VK_DATA_SIZE],

    /// Actual length of meaningful data in the buffer
    pub data_len: u32,

    /// Hash of the data for integrity
    pub hash: [u8; 32],

    /// Bump seed
    pub bump: u8,
}

// ────────────────────────────────────────────────────────────────
// Proof Data (passed as instruction argument)
// ────────────────────────────────────────────────────────────────

/// Groth16 proof components (BN254 curve).
/// Simplified representation for on-chain storage.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct ProofData {
    /// Proof element A (G1 point, 64 bytes)
    pub a: [u8; 64],

    /// Proof element B (G2 point, 128 bytes)
    pub b: [u8; 128],

    /// Proof element C (G1 point, 64 bytes)
    pub c: [u8; 64],

    /// Nullifier hash (prevents double-use)
    pub nullifier: [u8; 32],
}
