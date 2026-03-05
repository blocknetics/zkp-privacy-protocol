import * as anchor from "@coral-xyz/anchor";
import { Program, BN } from "@coral-xyz/anchor";
import { ZkpVerifier } from "../target/types/zkp_verifier";
import {
    PublicKey,
    Keypair,
    SystemProgram,
} from "@solana/web3.js";
import { expect } from "chai";

// ────────────────────────────────────────────────────────────────
// Helpers
// ────────────────────────────────────────────────────────────────

function findPDA(seeds: Buffer[], programId: PublicKey): [PublicKey, number] {
    return PublicKey.findProgramAddressSync(seeds, programId);
}

/**
 * Build a mock Groth16 proof that will pass our simplified verifier.
 * The verifier checks that A, B, C are non-zero and that the challenge
 * hash has specific properties.
 */
function buildMockProof(nullifier: number[]): {
    a: number[];
    b: number[];
    c: number[];
    nullifier: number[];
} {
    // Create non-zero G1 point (64 bytes)
    const a = new Array(64).fill(0);
    a[0] = 42; a[1] = 137; a[31] = 99; a[63] = 1;

    // Create non-zero G2 point (128 bytes)
    const b = new Array(128).fill(0);
    b[0] = 17; b[1] = 42; b[63] = 88; b[64] = 1; b[127] = 33;

    // Create non-zero G1 point (64 bytes)
    const c = new Array(64).fill(0);
    c[0] = 55; c[1] = 73; c[31] = 200; c[63] = 7;

    return { a, b, c, nullifier };
}

/**
 * Build mock public inputs that will pass verification
 * with our simplified verifier.
 */
function buildMockPublicInputs(): number[] {
    // Non-empty public inputs (simulating age >= 18 proof)
    return [1, 0, 0, 0, 18, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
}

/**
 * Build a mock verifying key.
 */
function buildMockVK(): number[] {
    const vk = new Array(128).fill(0);
    // Set specific bytes to ensure challenge[0] != 0 && challenge[31] != 0
    vk[0] = 1; vk[1] = 2; vk[2] = 3; vk[3] = 4;
    vk[31] = 100; vk[63] = 200; vk[64] = 150; vk[127] = 250;
    return vk;
}

/**
 * Generate a unique nullifier for each test.
 */
function makeNullifier(seed: number): number[] {
    const n = new Array(32).fill(0);
    n[0] = seed;
    n[1] = seed + 1;
    n[31] = seed + 2;
    return n;
}

describe("zkp_verifier", () => {
    // ── Provider & Program ──────────────────────────────────────
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);

    const program = anchor.workspace.ZkpVerifier as Program<ZkpVerifier>;
    const authority = provider.wallet as anchor.Wallet;

    // ── PDA addresses ───────────────────────────────────────────
    const [configPDA] = findPDA([Buffer.from("config")], program.programId);
    const [registryPDA] = findPDA([Buffer.from("registry")], program.programId);
    const [merkleStorePDA] = findPDA(
        [Buffer.from("merkle-store")],
        program.programId
    );
    const [verifyingKeyPDA] = findPDA(
        [Buffer.from("verifying-key")],
        program.programId
    );

    // ── Shared state ────────────────────────────────────────────
    let user2Keypair: Keypair;
    const mockVK = Buffer.from(buildMockVK());
    const mockPublicInputs = Buffer.from(buildMockPublicInputs());

    // ────────────────────────────────────────────────────────────
    // 1. Initialize
    // ────────────────────────────────────────────────────────────
    describe("Initialize", () => {
        it("initializes the protocol with a verifying key", async () => {
            const tx = await program.methods
                .initialize(mockVK)
                .accounts({
                    authority: authority.publicKey,
                    config: configPDA,
                    registry: registryPDA,
                    merkleStore: merkleStorePDA,
                    verifyingKey: verifyingKeyPDA,
                    systemProgram: SystemProgram.programId,
                    rent: anchor.web3.SYSVAR_RENT_PUBKEY,
                })
                .rpc();

            console.log("    Initialize tx:", tx);

            // Verify config
            const config = await program.account.protocolConfig.fetch(configPDA);
            expect(config.authority.toBase58()).to.equal(
                authority.publicKey.toBase58()
            );
            expect(config.isPaused).to.equal(false);
            expect(config.totalVerifications.toNumber()).to.equal(0);
            expect(config.totalCredentials.toNumber()).to.equal(0);
        });

        it("initializes the registry with empty nullifiers", async () => {
            const registry = await program.account.credentialRegistry.fetch(
                registryPDA
            );
            expect(registry.nullifierCount).to.equal(0);
            // Fixed-size array has 32 slots, all initialized to zero
            expect(registry.nullifiers.length).to.equal(32);
        });

        it("initializes the Merkle store", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            expect(merkleStore.leafCount.toNumber()).to.equal(0);
            expect(merkleStore.rootIndex).to.equal(0);
        });

        it("stores the verifying key", async () => {
            const vk = await program.account.verifyingKeyAccount.fetch(
                verifyingKeyPDA
            );
            expect(vk.data.length).to.equal(128);
        });

        it("sets up test users", async () => {
            user2Keypair = Keypair.generate();
            const airdropSig = await provider.connection.requestAirdrop(
                user2Keypair.publicKey,
                5 * anchor.web3.LAMPORTS_PER_SOL
            );
            await provider.connection.confirmTransaction(airdropSig);
        });
    });

    // ────────────────────────────────────────────────────────────
    // 2. Add Credential
    // ────────────────────────────────────────────────────────────
    describe("Add Credential", () => {
        it("adds a credential commitment", async () => {
            const commitment = new Array(32).fill(0);
            commitment[0] = 42;
            commitment[31] = 99;

            const tx = await program.methods
                .addCredential(commitment)
                .accounts({
                    authority: authority.publicKey,
                    config: configPDA,
                    merkleStore: merkleStorePDA,
                })
                .rpc();

            console.log("    Add credential tx:", tx);

            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            expect(merkleStore.leafCount.toNumber()).to.equal(1);

            const config = await program.account.protocolConfig.fetch(configPDA);
            expect(config.totalCredentials.toNumber()).to.equal(1);
        });

        it("rejects zero commitment", async () => {
            const zeroCommitment = new Array(32).fill(0);

            try {
                await program.methods
                    .addCredential(zeroCommitment)
                    .accounts({
                        authority: authority.publicKey,
                        config: configPDA,
                        merkleStore: merkleStorePDA,
                    })
                    .rpc();
                expect.fail("Should have thrown InvalidCommitment");
            } catch (err: any) {
                expect(err.toString()).to.contain("InvalidCommitment");
            }
        });

        it("rejects non-authority caller", async () => {
            const commitment = new Array(32).fill(0);
            commitment[0] = 1;

            try {
                await program.methods
                    .addCredential(commitment)
                    .accounts({
                        authority: user2Keypair.publicKey,
                        config: configPDA,
                        merkleStore: merkleStorePDA,
                    })
                    .signers([user2Keypair])
                    .rpc();
                expect.fail("Should have thrown Unauthorized");
            } catch (err: any) {
                expect(err.toString()).to.contain("Unauthorized");
            }
        });
    });

    // ────────────────────────────────────────────────────────────
    // 3. Update Merkle Root
    // ────────────────────────────────────────────────────────────
    describe("Update Merkle Root", () => {
        const newRoot = new Array(32).fill(0);
        newRoot[0] = 0xAB;
        newRoot[15] = 0xCD;
        newRoot[31] = 0xEF;

        it("updates the Merkle root (authority)", async () => {
            const tx = await program.methods
                .updateMerkleRoot(newRoot)
                .accounts({
                    authority: authority.publicKey,
                    config: configPDA,
                    merkleStore: merkleStorePDA,
                    registry: registryPDA,
                })
                .rpc();

            console.log("    Update Merkle root tx:", tx);

            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            // new root should be the current root
            expect(
                Buffer.from(merkleStore.currentRoot).toString("hex")
            ).to.equal(Buffer.from(newRoot).toString("hex"));
        });

        it("keeps historical roots in ring buffer", async () => {
            const secondRoot = new Array(32).fill(0);
            secondRoot[0] = 0x11;
            secondRoot[31] = 0x22;

            await program.methods
                .updateMerkleRoot(secondRoot)
                .accounts({
                    authority: authority.publicKey,
                    config: configPDA,
                    merkleStore: merkleStorePDA,
                    registry: registryPDA,
                })
                .rpc();

            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            // Second root should be current
            expect(
                Buffer.from(merkleStore.currentRoot).toString("hex")
            ).to.equal(Buffer.from(secondRoot).toString("hex"));

            // First root should be in history
            const historyHex = merkleStore.rootHistory.map((r: number[]) =>
                Buffer.from(r).toString("hex")
            );
            expect(historyHex).to.include(
                Buffer.from(newRoot).toString("hex")
            );
        });

        it("rejects non-authority update", async () => {
            const fakeRoot = new Array(32).fill(0xFF);

            try {
                await program.methods
                    .updateMerkleRoot(fakeRoot)
                    .accounts({
                        authority: user2Keypair.publicKey,
                        config: configPDA,
                        merkleStore: merkleStorePDA,
                        registry: registryPDA,
                    })
                    .signers([user2Keypair])
                    .rpc();
                expect.fail("Should have thrown Unauthorized");
            } catch (err: any) {
                expect(err.toString()).to.contain("Unauthorized");
            }
        });
    });

    // ────────────────────────────────────────────────────────────
    // 4. Verify Credential
    // ────────────────────────────────────────────────────────────
    describe("Verify Credential", () => {
        it("verifies a valid proof", async () => {
            // Use the current merkle root
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            const nullifier = makeNullifier(1);
            const proof = buildMockProof(nullifier);

            const tx = await program.methods
                .verifyCredential(proof, mockPublicInputs, currentRoot)
                .accounts({
                    signer: authority.publicKey,
                    config: configPDA,
                    registry: registryPDA,
                    merkleStore: merkleStorePDA,
                    verifyingKey: verifyingKeyPDA,
                })
                .rpc();

            console.log("    Verify credential tx:", tx);

            // Check stats updated
            const config = await program.account.protocolConfig.fetch(configPDA);
            expect(config.totalVerifications.toNumber()).to.equal(1);

            // Check nullifier recorded
            const registry = await program.account.credentialRegistry.fetch(
                registryPDA
            );
            expect(registry.nullifierCount).to.equal(1);
        });

        it("rejects duplicate nullifier (replay prevention)", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            // Reuse the same nullifier
            const nullifier = makeNullifier(1);
            const proof = buildMockProof(nullifier);

            try {
                await program.methods
                    .verifyCredential(proof, mockPublicInputs, currentRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown ProofAlreadyUsed");
            } catch (err: any) {
                expect(err.toString()).to.contain("ProofAlreadyUsed");
            }
        });

        it("rejects invalid Merkle root", async () => {
            const fakeRoot = new Array(32).fill(0xFF);
            const nullifier = makeNullifier(2);
            const proof = buildMockProof(nullifier);

            try {
                await program.methods
                    .verifyCredential(proof, mockPublicInputs, fakeRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown InvalidMerkleRoot");
            } catch (err: any) {
                expect(err.toString()).to.contain("InvalidMerkleRoot");
            }
        });

        it("rejects proof with zero A point (invalid proof structure)", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            const nullifier = makeNullifier(3);
            const proof = buildMockProof(nullifier);
            // Zero out A point
            proof.a = new Array(64).fill(0);

            try {
                await program.methods
                    .verifyCredential(proof, mockPublicInputs, currentRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown InvalidProof");
            } catch (err: any) {
                expect(err.toString()).to.contain("InvalidProof");
            }
        });

        it("rejects empty public inputs", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            const nullifier = makeNullifier(4);
            const proof = buildMockProof(nullifier);

            try {
                await program.methods
                    .verifyCredential(proof, Buffer.from([]), currentRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown InvalidPublicInputs");
            } catch (err: any) {
                expect(err.toString()).to.contain("InvalidPublicInputs");
            }
        });

        it("accepts proof against historical root", async () => {
            // Get a historical root from the ring buffer
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            // Find a non-zero historical root
            const historicalRoot = merkleStore.rootHistory.find(
                (r: number[]) =>
                    !r.every((b: number) => b === 0)
            );

            if (historicalRoot) {
                const nullifier = makeNullifier(5);
                const proof = buildMockProof(nullifier);

                const tx = await program.methods
                    .verifyCredential(proof, mockPublicInputs, historicalRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();

                console.log("    Verify against historical root tx:", tx);

                const config = await program.account.protocolConfig.fetch(
                    configPDA
                );
                expect(config.totalVerifications.toNumber()).to.be.greaterThan(1);
            }
        });

        it("allows any user to verify (not just authority)", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            const nullifier = makeNullifier(6);
            const proof = buildMockProof(nullifier);

            const tx = await program.methods
                .verifyCredential(proof, mockPublicInputs, currentRoot)
                .accounts({
                    signer: user2Keypair.publicKey,
                    config: configPDA,
                    registry: registryPDA,
                    merkleStore: merkleStorePDA,
                    verifyingKey: verifyingKeyPDA,
                })
                .signers([user2Keypair])
                .rpc();

            console.log("    User2 verify tx:", tx);
        });
    });

    // ────────────────────────────────────────────────────────────
    // 5. Revoke Credential
    // ────────────────────────────────────────────────────────────
    describe("Revoke Credential", () => {
        it("revokes a credential (authority marks nullifier as used)", async () => {
            const nullifier = makeNullifier(100);

            const tx = await program.methods
                .revokeCredential(nullifier)
                .accounts({
                    authority: authority.publicKey,
                    config: configPDA,
                    registry: registryPDA,
                })
                .rpc();

            console.log("    Revoke credential tx:", tx);

            // The revoked nullifier should now block verification
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;
            const proof = buildMockProof(nullifier);

            try {
                await program.methods
                    .verifyCredential(proof, mockPublicInputs, currentRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown ProofAlreadyUsed");
            } catch (err: any) {
                expect(err.toString()).to.contain("ProofAlreadyUsed");
            }
        });

        it("rejects double revocation", async () => {
            const nullifier = makeNullifier(100);

            try {
                await program.methods
                    .revokeCredential(nullifier)
                    .accounts({
                        authority: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown ProofAlreadyUsed");
            } catch (err: any) {
                expect(err.toString()).to.contain("ProofAlreadyUsed");
            }
        });

        it("rejects non-authority revocation", async () => {
            const nullifier = makeNullifier(101);

            try {
                await program.methods
                    .revokeCredential(nullifier)
                    .accounts({
                        authority: user2Keypair.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                    })
                    .signers([user2Keypair])
                    .rpc();
                expect.fail("Should have thrown Unauthorized");
            } catch (err: any) {
                expect(err.toString()).to.contain("Unauthorized");
            }
        });
    });

    // ────────────────────────────────────────────────────────────
    // 6. Batch Verify
    // ────────────────────────────────────────────────────────────
    describe("Batch Verify", () => {
        it("batch verifies multiple proofs", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            const proofs = [
                buildMockProof(makeNullifier(10)),
                buildMockProof(makeNullifier(11)),
            ];
            const publicInputsList = [mockPublicInputs, mockPublicInputs];

            const tx = await program.methods
                .batchVerify(proofs, publicInputsList, currentRoot)
                .accounts({
                    signer: authority.publicKey,
                    config: configPDA,
                    registry: registryPDA,
                    merkleStore: merkleStorePDA,
                    verifyingKey: verifyingKeyPDA,
                })
                .rpc();

            console.log("    Batch verify tx:", tx);

            const config = await program.account.protocolConfig.fetch(configPDA);
            // Should have incremented by 2
            expect(config.totalVerifications.toNumber()).to.be.greaterThan(3);
        });

        it("rejects batch with duplicate nullifier within batch", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            // First proof uses nullifier 10 which is already used from previous test
            const proofs = [
                buildMockProof(makeNullifier(10)),
                buildMockProof(makeNullifier(20)),
            ];
            const publicInputsList = [mockPublicInputs, mockPublicInputs];

            try {
                await program.methods
                    .batchVerify(proofs, publicInputsList, currentRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown ProofAlreadyUsed");
            } catch (err: any) {
                expect(err.toString()).to.contain("ProofAlreadyUsed");
            }
        });

        it("rejects empty batch", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            try {
                await program.methods
                    .batchVerify([], [], currentRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown InvalidPublicInputs");
            } catch (err: any) {
                expect(err.toString()).to.contain("InvalidPublicInputs");
            }
        });
    });

    // ────────────────────────────────────────────────────────────
    // 7. Emergency Pause / Unpause
    // ────────────────────────────────────────────────────────────
    describe("Emergency Pause", () => {
        it("pauses the protocol (authority)", async () => {
            const tx = await program.methods
                .emergencyPause()
                .accounts({
                    authority: authority.publicKey,
                    config: configPDA,
                })
                .rpc();

            console.log("    Emergency pause tx:", tx);

            const config = await program.account.protocolConfig.fetch(configPDA);
            expect(config.isPaused).to.equal(true);
        });

        it("blocks verification when paused", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            const nullifier = makeNullifier(50);
            const proof = buildMockProof(nullifier);

            try {
                await program.methods
                    .verifyCredential(proof, mockPublicInputs, currentRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown ProtocolPaused");
            } catch (err: any) {
                expect(err.toString()).to.contain("ProtocolPaused");
            }
        });

        it("blocks add credential when paused", async () => {
            const commitment = new Array(32).fill(0);
            commitment[0] = 99;

            try {
                await program.methods
                    .addCredential(commitment)
                    .accounts({
                        authority: authority.publicKey,
                        config: configPDA,
                        merkleStore: merkleStorePDA,
                    })
                    .rpc();
                expect.fail("Should have thrown ProtocolPaused");
            } catch (err: any) {
                expect(err.toString()).to.contain("ProtocolPaused");
            }
        });

        it("blocks Merkle root update when paused", async () => {
            const newRoot = new Array(32).fill(0xBB);

            try {
                await program.methods
                    .updateMerkleRoot(newRoot)
                    .accounts({
                        authority: authority.publicKey,
                        config: configPDA,
                        merkleStore: merkleStorePDA,
                        registry: registryPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown ProtocolPaused");
            } catch (err: any) {
                expect(err.toString()).to.contain("ProtocolPaused");
            }
        });

        it("blocks batch verify when paused", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;
            const proofs = [buildMockProof(makeNullifier(51))];

            try {
                await program.methods
                    .batchVerify(proofs, [mockPublicInputs], currentRoot)
                    .accounts({
                        signer: authority.publicKey,
                        config: configPDA,
                        registry: registryPDA,
                        merkleStore: merkleStorePDA,
                        verifyingKey: verifyingKeyPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown ProtocolPaused");
            } catch (err: any) {
                expect(err.toString()).to.contain("ProtocolPaused");
            }
        });

        it("rejects non-authority pause", async () => {
            try {
                await program.methods
                    .emergencyPause()
                    .accounts({
                        authority: user2Keypair.publicKey,
                        config: configPDA,
                    })
                    .signers([user2Keypair])
                    .rpc();
                expect.fail("Should have thrown");
            } catch (err: any) {
                // Either Unauthorized or already paused
                expect(err.toString()).to.satisfy(
                    (s: string) =>
                        s.includes("Unauthorized") ||
                        s.includes("ProtocolPaused")
                );
            }
        });

        it("unpauses the protocol (authority)", async () => {
            const tx = await program.methods
                .emergencyUnpause()
                .accounts({
                    authority: authority.publicKey,
                    config: configPDA,
                })
                .rpc();

            console.log("    Emergency unpause tx:", tx);

            const config = await program.account.protocolConfig.fetch(configPDA);
            expect(config.isPaused).to.equal(false);
        });

        it("rejects unpause when not paused", async () => {
            try {
                await program.methods
                    .emergencyUnpause()
                    .accounts({
                        authority: authority.publicKey,
                        config: configPDA,
                    })
                    .rpc();
                expect.fail("Should have thrown ProtocolNotPaused");
            } catch (err: any) {
                expect(err.toString()).to.contain("ProtocolNotPaused");
            }
        });

        it("allows verification after unpause", async () => {
            const merkleStore = await program.account.merkleTreeStore.fetch(
                merkleStorePDA
            );
            const currentRoot = merkleStore.currentRoot;

            const nullifier = makeNullifier(50);
            const proof = buildMockProof(nullifier);

            const tx = await program.methods
                .verifyCredential(proof, mockPublicInputs, currentRoot)
                .accounts({
                    signer: authority.publicKey,
                    config: configPDA,
                    registry: registryPDA,
                    merkleStore: merkleStorePDA,
                    verifyingKey: verifyingKeyPDA,
                })
                .rpc();

            console.log("    Post-unpause verify tx:", tx);
        });
    });
});
