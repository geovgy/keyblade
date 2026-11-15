use crate::{
    Keystore,
    KeystoreProof,
    utils::{
        get_nonce_nullifier, get_registration_update_nullifier, get_update_nullifier,
        verify_previous_nonce,
    },
};
use indexed_merkle_tree::IMTProof;
use shared::{proofs::RecursiveInnerProof, types::NullifyingSecret};
use signer::ECRecoverSig;

pub struct RegistryChange {
    pub registry_leaf: Field,
    pub nonce_nullifier: Field,
    pub update_nullifier: Field, // Inserted directly as the nullifier leaf key.
}

pub fn authorize_owner<let R: u32, let N: u32>(
    keystore: Keystore,
    owner: KeystoreProof<R, N>,
    registry_root: Field,
    nullifier_root: Field,
    tree_epoch: Field,
    nullifying_secret: NullifyingSecret,
    message: [u8; 32],
    signature: Option<ECRecoverSig>,
    proof: Option<RecursiveInnerProof>,
) {
    assert(owner.keystore.signer.is_owner, "signer must be an owner");
    assert(
        owner.keystore.get_account_address() == keystore.get_account_address(),
        "owner belongs to another account",
    );
    let _ = owner.authorize(
        registry_root,
        nullifier_root,
        tree_epoch,
        nullifying_secret,
        message,
        signature,
        proof,
    );
}

// Callers must verify the bootstrap signature or authorize an existing owner.
pub fn register_keystore<let N: u32>(
    keystore: Keystore,
    nullifying_secret: NullifyingSecret,
    nonce: Field,
    nonce_nullifier_root: Field,
    previous_nonce_proof: IMTProof<N>,
) -> RegistryChange {
    keystore.assert_nullifying_secret(nullifying_secret);
    verify_previous_nonce(
        nonce_nullifier_root,
        nullifying_secret,
        keystore.eth_address,
        nonce,
        previous_nonce_proof,
    );
    RegistryChange {
        registry_leaf: keystore.get_registry_leaf(),
        nonce_nullifier: get_nonce_nullifier(nullifying_secret, keystore.eth_address, nonce),
        update_nullifier: get_registration_update_nullifier(
            nullifying_secret,
            keystore.eth_address,
            nonce,
        ),
    }
}

// Callers must authorize the owner before updating a keystore.
pub fn update_keystore<let R: u32, let N: u32>(
    keystore: Keystore,
    nullifying_secret: NullifyingSecret,
    nonce: Field,
    previous_tree_epoch: Field,
    previous_registry_root: Field,
    previous_nullifier_root: Field,
    previous: KeystoreProof<R, N>,
    nonce_nullifier_root: Field,
    previous_nonce_proof: IMTProof<N>,
) -> RegistryChange {
    assert(nonce != 0, "updates require a previous nonce");
    keystore.assert_nullifying_secret(nullifying_secret);
    assert(
        previous.keystore.get_account_address() == keystore.get_account_address(),
        "previous leaf belongs to another account",
    );
    previous.verify_active(
        previous_registry_root,
        previous_nullifier_root,
        previous_tree_epoch,
        nullifying_secret,
    );
    verify_previous_nonce(
        nonce_nullifier_root,
        nullifying_secret,
        keystore.eth_address,
        nonce,
        previous_nonce_proof,
    );
    RegistryChange {
        registry_leaf: keystore.get_registry_leaf(),
        nonce_nullifier: get_nonce_nullifier(nullifying_secret, keystore.eth_address, nonce),
        update_nullifier: get_update_nullifier(nullifying_secret, previous.leaf_index),
    }
}
