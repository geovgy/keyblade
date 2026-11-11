use indexed_merkle_tree::IMTProof;
use keccak256::keccak256;
use keystore::{Keystore, KeystoreProof, registry::{register_keystore, update_keystore}};
use shared::{
    constants::{NULLIFIER_TREE_DEPTH, REGISTRY_TREE_DEPTH},
    proofs::RecursiveInnerProof,
    split_hashed_message,
    types::NullifyingSecret,
};
use signer::ECRecoverSig;

mod tests;

// keccak256("AccountConfig(uint256 chainId,uint256 account,uint256 keystoreLeaf,uint256 nonce,uint256 treeEpoch,uint256 previousTreeEpoch,uint256 previousLeafIndex,bool isRegistering)")
global ACCOUNT_CONFIG_TYPEHASH: [u8; 32] = [
    0x1c, 0xe4, 0x42, 0xb5, 0x98, 0xc8, 0x19, 0x59, 0x0a, 0xa8, 0x19, 0x63, 0x45, 0xe7, 0xf8, 0x58,
    0xa2, 0xca, 0xbe, 0x39, 0xa5, 0x31, 0x00, 0x83, 0x23, 0x03, 0xb1, 0xa5, 0x2d, 0x15, 0x56, 0x88,
];

fn get_eip712_hashed_message(
    domain: [u8; 32],
    chain_id: Field,
    keystore: Keystore,
    nonce: Field,
    new_tree_epoch: Field,
    previous_tree_epoch: Field,
    previous_leaf_index: Field,
    is_registering: bool,
) -> [u8; 32] {
    let fields = [
        chain_id,
        keystore.get_account_address(),
        keystore.get_registry_leaf(),
        nonce,
        new_tree_epoch,
        previous_tree_epoch,
        previous_leaf_index,
        is_registering as Field,
    ];
    // EIP-712 uses ABI-encoded 32-byte slots, including the full field-sized account.
    let mut encoded: [u8; 288] = [0; 288];
    for i in 0..32 {
        encoded[i] = ACCOUNT_CONFIG_TYPEHASH[i];
    }
    for i in 0..8 {
        let bytes: [u8; 32] = fields[i].to_be_bytes();
        for j in 0..32 {
            encoded[32 + i * 32 + j] = bytes[j];
        }
    }
    let struct_hash = keccak256(encoded, 288);
    keccak256([0x19, 0x01].concat(domain).concat(struct_hash), 66)
}

pub struct RegistrySetResult {
    pub registry_leaf: Field,
    pub nonce_nullifier: Field,
    pub update_nullifier: Field,
    pub eip712_domain_hi: Field,
    pub eip712_domain_lo: Field,
}

// The verifier must trust each root together with its public epoch, insert the
// new registry leaf in new_tree_epoch, and reject reused nonce/update nullifiers.
// The nonce root is trusted separately so the previous nonce and owner leaf can
// come from different trees.
fn main(
    chain_id: pub Field,
    new_tree_epoch: pub Field,
    auth_tree_epoch: pub Field,
    previous_tree_epoch: pub Field,
    auth_registry_root: pub Field,
    auth_nullifier_root: pub Field,
    previous_registry_root: pub Field,
    previous_nullifier_root: pub Field,
    nonce_nullifier_root: pub Field,
    eip712_domain: [u8; 32],
    is_registering: bool,
    new_keystore: Keystore,
    nullifying_secret: NullifyingSecret,
    nonce: Field,
    owner: KeystoreProof<REGISTRY_TREE_DEPTH, NULLIFIER_TREE_DEPTH>,
    previous: KeystoreProof<REGISTRY_TREE_DEPTH, NULLIFIER_TREE_DEPTH>,
    previous_nonce_proof: IMTProof<NULLIFIER_TREE_DEPTH>,
    signature: Option<ECRecoverSig>,
    auth_proof: Option<RecursiveInnerProof>,
) -> pub RegistrySetResult {
    let previous_leaf_index = if is_registering {
        0
    } else {
        previous.leaf_index
    };
    let message = get_eip712_hashed_message(
        eip712_domain,
        chain_id,
        new_keystore,
        nonce,
        new_tree_epoch,
        previous_tree_epoch,
        previous_leaf_index,
        is_registering,
    );
    let change = if is_registering {
        register_keystore(
            new_keystore,
            nullifying_secret,
            nonce,
            new_tree_epoch,
            auth_tree_epoch,
            auth_registry_root,
            auth_nullifier_root,
            nonce_nullifier_root,
            owner,
            previous_nonce_proof,
            message,
            signature,
            auth_proof,
        )
    } else {
        update_keystore(
            new_keystore,
            nullifying_secret,
            nonce,
            previous_tree_epoch,
            previous_registry_root,
            previous_nullifier_root,
            previous,
            auth_tree_epoch,
            auth_registry_root,
            auth_nullifier_root,
            nonce_nullifier_root,
            owner,
            previous_nonce_proof,
            message,
            signature,
            auth_proof,
        )
    };
    let (eip712_domain_hi, eip712_domain_lo) = split_hashed_message(eip712_domain);
    RegistrySetResult {
        registry_leaf: change.registry_leaf,
        nonce_nullifier: change.nonce_nullifier,
        update_nullifier: change.update_nullifier,
        eip712_domain_hi,
        eip712_domain_lo,
    }
}
