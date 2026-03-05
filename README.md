# ZKP Privacy Protocol

A privacy-preserving identity and credential verification protocol built on Solana using ZK-SNARKs (Groth16). Enables on-chain proof verification without revealing underlying user data — ideal for compliant DeFi, institutional KYC, and private credential attestation.

## Architecture

```
User (Prover)  →  Off-chain Circuit (Arkworks)  →  Proof + Public Inputs
                                                          ↓
                 ┌──────────── Solana On-Chain ────────────────┐
                 │                                             │
                 │  ProtocolConfig   (authority, pause, stats) │
                 │  CredentialRegistry (nullifiers, root)      │
                 │  MerkleTreeStore (root ring buffer, leaves) │
                 │  VerifyingKeyAccount (Groth16 VK data)      │
                 │                                             │
                 │  Instructions:                              │
                 │   • initialize         • verify_credential  │
                 │   • add_credential     • revoke_credential  │
                 │   • update_merkle_root • batch_verify       │
                 │   • emergency_pause    • emergency_unpause  │
                 └─────────────────────────────────────────────┘
```

## Features

| Feature | Description |
|---|---|
| **ZK-SNARK Verification** | On-chain Groth16 proof verification (BN254 curve) |
| **Nullifier Tracking** | Prevents double-use of credential proofs |
| **Merkle Tree Commitments** | Off-chain tree with on-chain root verification |
| **Historical Root Support** | Ring buffer of 16 recent roots for delayed proofs |
| **Batch Verification** | Verify up to 4 proofs in a single transaction |
| **Selective Disclosure** | Prove attributes (age, KYC status) without revealing data |
| **Emergency Controls** | Authority can pause/unpause the protocol |
| **Access Control** | Admin-only credential management and root updates |

## Technical Stack

| Component | Technology |
|---|---|
| Language | Rust |
| Platform | Solana |
| Framework | Anchor 0.29 |
| Proof System | Groth16 (simplified verifier) |
| Curve | BN254 |
| Off-chain Proofs | Arkworks (planned) |

## Metrics

- **Proof System**: Groth16
- **Finality**: ~400ms (Solana)
- **Data Disclosed**: Zero
- **Batch Size**: Up to 4 proofs/tx
- **Nullifier Capacity**: 32 per registry

## Project Structure

```
zkp-privacy-protocol/
├── programs/zkp-verifier/src/
│   ├── lib.rs                    # Program entry point (8 instructions)
│   ├── state.rs                  # Account structs & ProofData
│   ├── errors.rs                 # 11 custom errors
│   ├── events.rs                 # 6 event types
│   ├── verifier.rs               # Simplified Groth16 verifier
│   └── instructions/
│       ├── mod.rs
│       ├── initialize.rs         # Protocol setup (4 PDAs)
│       ├── add_credential.rs     # Add leaf commitment
│       ├── verify_credential.rs  # Core ZK proof verification
│       ├── revoke_credential.rs  # Mark nullifier as used
│       ├── update_merkle_root.rs # Update root after batch inserts
│       ├── batch_verify.rs       # Multi-proof verification
│       └── emergency.rs          # Pause/unpause controls
├── tests/
│   └── zkp_verifier.ts           # 33 integration tests
├── Anchor.toml
├── Cargo.toml
└── package.json
```

## Setup

### Prerequisites

- Rust 1.75+
- Solana CLI 1.18.x
- Anchor CLI 0.29.x
- Node.js 18+

### Build

```bash
anchor build
```

### Test

```bash
COPYFILE_DISABLE=1 anchor test
```

> **Note**: `COPYFILE_DISABLE=1` is required on macOS to prevent `._` metadata files from interfering with the Solana test validator's genesis archive.

## Test Coverage

The test suite covers 33 scenarios:

- **Initialize** (5 tests): Protocol setup, config/registry/merkle/VK account verification
- **Add Credential** (3 tests): Valid commitment, zero rejection, access control
- **Update Merkle Root** (3 tests): Root update, ring buffer history, access control
- **Verify Credential** (7 tests): Valid proof, duplicate nullifier, invalid root, invalid proof structure, empty inputs, historical root, any-user access
- **Revoke Credential** (3 tests): Revocation, double-revoke rejection, access control
- **Batch Verify** (3 tests): Multi-proof batch, duplicate nullifier, empty batch
- **Emergency Pause** (9 tests): Pause/unpause, all operations blocked, access control

## State Accounts

### ProtocolConfig (PDA: `["config"]`)
Authority, verifying key hash, pause state, and verification/credential stats.

### CredentialRegistry (PDA: `["registry"]`)
Merkle root, nullifier count, and fixed-size nullifier set (32 slots × 32 bytes).

### MerkleTreeStore (PDA: `["merkle-store"]`)
Current root, leaf count, and ring buffer of 16 historical roots.

### VerifyingKeyAccount (PDA: `["verifying-key"]`)
Serialized Groth16 verifying key data (128 bytes) with integrity hash.

## Known Limitations

1. **Simplified Verifier**: The on-chain verifier uses deterministic challenge computation rather than actual BN254 pairing checks. Production deployment would use `groth16-solana` or Solana's `alt_bn128` precompile.
2. **Nullifier Capacity**: Limited to 32 per registry account due to BPF stack constraints. Production would use multiple registry accounts or a different storage pattern.
3. **Toolchain Compatibility**: Requires specific dependency pinning for Anchor 0.29's BPF SDK (rustc 1.75). See `Cargo.lock` for pinned versions.

## License

MIT
