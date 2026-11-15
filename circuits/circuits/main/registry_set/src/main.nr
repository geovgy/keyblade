use indexed_merkle_tree::IMTProof;
use keccak256::keccak256;
use keystore::{Keystore, KeystoreProof, registry::{authorize_owner, register_keystore, update_keystore}};
use shared::{
    constants::{NULLIFIER_TREE_DEPTH, REGISTRY_TREE_DEPTH},
    proofs::RecursiveInnerProof,
    hash,
    split_hashed_message,
    types::NullifyingSecret,
};
use signer::ECRecoverSig;

mod tests;

// keccak256("AccountConfig(uint256 chainId,uint256 account,uint256 keystoreLeaf,uint256 nonce,uint256 previousTreeEpoch,uint256 previousLeafIndex,bool isRegistering)")
global ACCOUNT_CONFIG_TYPEHASH: [u8; 32] = [
    0x64, 0xe9, 0x2b, 0xa1, 0xdb, 0x92, 0xcc, 0x05, 0x06, 0x56, 0x09, 0x4b, 0x55, 0x12, 0x7c, 0xc6,
    0x0c, 0xe1, 0x0b, 0xdd, 0xa4, 0xce, 0x8c, 0x82, 0xbe, 0x85, 0x9e, 0x7e, 0x52, 0xd8, 0x5a, 0x82,
];

fn get_eip712_hashed_message(
    domain: [u8; 32],
    chain_id: Field,
    keystore: Keystore,
    nonce: Field,
    previous_tree_epoch: Field,
    previous_leaf_index: Field,
    is_registering: bool,
) -> [u8; 32] {
    let fields = [
        chain_id,
        keystore.get_account_address(),
        keystore.get_registry_leaf(),
        nonce,
        previous_tree_epoch,
        previous_leaf_index,
        is_registering as Field,
    ];
    // EIP-712 uses ABI-encoded 32-byte slots, including the full field-sized account.
    let mut encoded: [u8; 256] = [0; 256];
    for i in 0..32 {
        encoded[i] = ACCOUNT_CONFIG_TYPEHASH[i];
    }
    for i in 0..7 {
        let bytes: [u8; 32] = fields[i].to_be_bytes();
        for j in 0..32 {
            encoded[32 + i * 32 + j] = bytes[j];
        }
    }
    let struct_hash = keccak256(encoded, 256);
    keccak256([0x19, 0x01].concat(domain).concat(struct_hash), 66)
}

pub struct RegistrySetResult {
    pub auth_roots_hash: Field,
    pub previous_roots_hash: Field,
    pub nonce_roots_hash: Field,
    pub registry_leaf: Field,
    pub nonce_nullifier: Field,
    pub update_nullifier: Field,
    pub eip712_domain_hi: Field,
    pub eip712_domain_lo: Field,
}

// The verifier checks liveness of each root-pair hash and binds auth/previous
// hashes to their public epochs. It rejects reused nonce and update nullifiers.
// The nonce pair is separate so the previous nonce and owner may be in different
// epochs. Individual registry and nullifier roots remain private.
fn main(
    chain_id: pub Field,
    auth_tree_epoch: pub Field,
    previous_tree_epoch: pub Field,
    auth_registry_root: Field,
    auth_nullifier_root: Field,
    previous_registry_root: Field,
    previous_nullifier_root: Field,
    nonce_tree_epoch: Field,
    nonce_registry_root: Field,
    nonce_nullifier_root: Field,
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
        previous_tree_epoch,
        previous_leaf_index,
        is_registering,
    );
    if nonce == 0 {
        assert(is_registering, "updates require a previous nonce");
        // Bootstrap the account with its Ethereum address.
        signature.unwrap().verify_signature(new_keystore.eth_address, message);
    } else {
        authorize_owner(
            new_keystore,
            owner,
            auth_registry_root,
            auth_nullifier_root,
            auth_tree_epoch,
            nullifying_secret,
            message,
            signature,
            auth_proof,
        );
    }
    let change = if is_registering {
        register_keystore(
            new_keystore,
            nullifying_secret,
            nonce,
            nonce_nullifier_root,
            previous_nonce_proof,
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
            nonce_nullifier_root,
            previous_nonce_proof,
        )
    };
    let (eip712_domain_hi, eip712_domain_lo) = split_hashed_message(eip712_domain);
    RegistrySetResult {
        auth_roots_hash: hash([auth_tree_epoch, auth_registry_root, auth_nullifier_root]),
        previous_roots_hash: hash([previous_tree_epoch, previous_registry_root, previous_nullifier_root]),
        nonce_roots_hash: hash([nonce_tree_epoch, nonce_registry_root, nonce_nullifier_root]),
        registry_leaf: change.registry_leaf,
        nonce_nullifier: change.nonce_nullifier,
        update_nullifier: change.update_nullifier,
        eip712_domain_hi,
        eip712_domain_lo,
    }
}
