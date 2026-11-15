use indexed_merkle_tree::IMTProof;
use shared::{
    get_account_address,
    hash,
    merkle::assert_lean_merkle_leaf_membership,
    proofs::RecursiveInnerProof,
    types::{EthereumAddress, NullifyingPublicKey, NullifyingSecret},
};
use signer::{ECRecoverSig, Signer};
use utils::get_update_nullifier;

pub mod utils;
pub mod registry;
mod tests;

pub struct Keystore {
    pub eth_address: EthereumAddress,
    pub nullifying_public_key: NullifyingPublicKey,
    pub signer: Signer,
}

// Registry leaves are append-only. A leaf is active until its update-nullifier
// key appears in the same epoch's indexed nullifier tree.
pub struct KeystoreProof<let R: u32, let N: u32> {
    pub keystore: Keystore,
    pub leaf_index: Field,
    pub registry_size: Field,
    pub registry_siblings: [Field; R],
    pub nullifier_proof: IMTProof<N>,
}

impl Keystore {
    pub fn new(
        eth_address: EthereumAddress,
        nullifying_public_key: NullifyingPublicKey,
        signer: Signer,
    ) -> Self {
        Self { eth_address, nullifying_public_key, signer }
    }

    pub fn get_account_address(self) -> Field {
        get_account_address(self.eth_address, self.nullifying_public_key)
    }

    pub fn get_registry_leaf(self) -> Field {
        hash([
            self.get_account_address(),
            self.signer.address,
            self.signer.is_owner as Field,
            self.signer.ecdsa_enabled as Field,
            self.signer.auth_proof_vk_hash,
            self.signer.permission_hash,
        ])
    }

    pub fn assert_nullifying_secret(self, nullifying_secret: NullifyingSecret) {
        assert(
            hash([nullifying_secret]) == self.nullifying_public_key,
            "nullifying secret does not match keystore",
        );
    }
}

impl<let R: u32, let N: u32> KeystoreProof<R, N> {
    pub fn verify_active(
        self,
        registry_root: Field,
        nullifier_root: Field,
        _tree_epoch: Field,
        nullifying_secret: NullifyingSecret,
    ) {
        self.keystore.assert_nullifying_secret(nullifying_secret);
        assert_lean_merkle_leaf_membership(
            registry_root,
            self.keystore.get_registry_leaf(),
            self.leaf_index,
            self.registry_size,
            self.registry_siblings,
        );
        assert(self.nullifier_proof.root == nullifier_root, "nullifier root mismatch");
        self.nullifier_proof.verify_exclusion(
            hash,
            hash,
            get_update_nullifier(nullifying_secret, self.leaf_index),
        );
    }

    pub fn authorize(
        self,
        registry_root: Field,
        nullifier_root: Field,
        tree_epoch: Field,
        nullifying_secret: NullifyingSecret,
        message: [u8; 32],
        signature: Option<ECRecoverSig>,
        proof: Option<RecursiveInnerProof>,
    ) -> (Field, Field) {
        self.verify_active(registry_root, nullifier_root, tree_epoch, nullifying_secret);
        self.keystore.signer.verify_auth(message, signature, proof)
    }
}
