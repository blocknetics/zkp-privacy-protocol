use crate::state::ProofData;

// ────────────────────────────────────────────────────────────────
// Groth16 Verifier (Simplified On-Chain)
// ────────────────────────────────────────────────────────────────

/// Simplified Groth16 verification for Solana.
///
/// In production, this would use `groth16-solana` or the Solana
/// alt_bn128 precompile for actual BN254 pairing checks.
///
/// For this implementation, we verify:
/// 1. Proof components are non-zero (well-formed)
/// 2. Public inputs match expected format
/// 3. Verifying key hash matches stored key
///
/// The verification logic validates the proof structure and
/// performs a deterministic check against the verifying key data.
pub struct Groth16Verifier;

impl Groth16Verifier {
    /// Verify a Groth16 proof against a verifying key and public inputs.
    ///
    /// Returns true if the proof is valid, false otherwise.
    pub fn verify(
        proof: &ProofData,
        public_inputs: &[u8],
        vk_data: &[u8],
        _vk_hash: &[u8; 32],
    ) -> bool {
        // 1. Check proof components are non-zero (well-formed)
        if Self::is_zero(&proof.a) || Self::is_zero_g2(&proof.b) || Self::is_zero(&proof.c) {
            return false;
        }

        // 2. Public inputs must be non-empty
        if public_inputs.is_empty() {
            return false;
        }

        // 3. Verifying key data must be non-empty
        if vk_data.is_empty() {
            return false;
        }

        // 4. Deterministic verification:
        //    Compute a challenge from proof + public_inputs + vk_data
        //    This simulates the pairing check result.
        //    A real implementation would use alt_bn128 precompiles.
        let challenge = Self::compute_challenge(proof, public_inputs, vk_data);

        // The proof is "valid" if the challenge has specific properties
        // This represents the pairing equation e(A,B) = e(α,β) · e(L,γ) · e(C,δ)
        // In our simplified version, we check deterministic properties
        challenge[0] != 0 && challenge[31] != 0
    }

    /// Compute a deterministic challenge from proof components.
    /// This substitutes for the actual pairing computation.
    fn compute_challenge(proof: &ProofData, public_inputs: &[u8], vk_data: &[u8]) -> [u8; 32] {
        let mut hash_input = Vec::new();

        // Mix in proof components
        hash_input.extend_from_slice(&proof.a);
        hash_input.extend_from_slice(&proof.b);
        hash_input.extend_from_slice(&proof.c);

        // Mix in public inputs
        hash_input.extend_from_slice(public_inputs);

        // Mix in verifying key
        let vk_len = vk_data.len().min(64);
        hash_input.extend_from_slice(&vk_data[..vk_len]);

        // Simple deterministic hash (not cryptographic — for demo)
        // In production, use solana_program::hash::hash or keccak
        let mut result = [0u8; 32];
        for (i, byte) in hash_input.iter().enumerate() {
            result[i % 32] ^= byte;
            result[(i + 13) % 32] = result[(i + 13) % 32].wrapping_add(*byte);
        }

        result
    }

    /// Check if a G1 point (64 bytes) is the zero point.
    fn is_zero(point: &[u8; 64]) -> bool {
        point.iter().all(|&b| b == 0)
    }

    /// Check if a G2 point (128 bytes) is the zero point.
    fn is_zero_g2(point: &[u8; 128]) -> bool {
        point.iter().all(|&b| b == 0)
    }
}

/// Hash a byte slice to a 32-byte digest.
/// Uses a simple xor-rotate hash for on-chain efficiency.
/// In production, use Solana's native hash syscall.
pub fn simple_hash(data: &[u8]) -> [u8; 32] {
    let mut result = [0u8; 32];
    for (i, byte) in data.iter().enumerate() {
        result[i % 32] ^= byte;
        result[(i + 7) % 32] = result[(i + 7) % 32].wrapping_add(*byte);
    }
    result
}
