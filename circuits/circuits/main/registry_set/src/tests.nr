use crate::{ACCOUNT_CONFIG_TYPEHASH, get_eip712_hashed_message, main};
use indexed_merkle_tree::IMTProof;
use keccak256::keccak256;
use keystore::{
    Keystore,
    KeystoreProof,
    utils::{get_nonce_nullifier, get_registration_update_nullifier, get_update_nullifier},
};
use shared::{constants::{NULLIFIER_TREE_DEPTH, REGISTRY_TREE_DEPTH}, hash};
use signer::ECRecoverSig;

#[test]
fn eip712_typehash_matches_the_schema() {
    let schema = "AccountConfig(uint256 chainId,uint256 account,uint256 keystoreLeaf,uint256 nonce,uint256 treeEpoch,uint256 previousTreeEpoch,uint256 previousLeafIndex,bool isRegistering)";
    assert(keccak256(schema.as_bytes(), 170) == ACCOUNT_CONFIG_TYPEHASH);
}

fn fixture_keystore() -> Keystore {
    let mut config: Keystore = std::mem::zeroed();
    config.eth_address = 0x7e5f4552091a69125d5dfcb7b8c2659029395bdf;
    config.nullifying_public_key = hash([42]);
    config.signer.address = config.eth_address;
    config.signer.is_owner = true;
    config.signer.ecdsa_enabled = true;
    config.signer.auth_proof_vk_hash = 22;
    config
}

#[test]
fn eip712_binds_the_complete_leaf_and_change_context() {
    let config = fixture_keystore();
    let expected = get_eip712_hashed_message([0; 32], 1, config, 2, 7, 6, 3, false);
    for i in 0..7 {
        let mut altered = config;
        if i == 0 {
            altered.eth_address += 1;
        }
        if i == 1 {
            altered.nullifying_public_key += 1;
        }
        if i == 2 {
            altered.signer.address += 1;
        }
        if i == 3 {
            altered.signer.is_owner = false;
        }
        if i == 4 {
            altered.signer.ecdsa_enabled = false;
        }
        if i == 5 {
            altered.signer.auth_proof_vk_hash += 1;
        }
        if i == 6 {
            altered.eth_address += 0x1000000000000000000000000000000000000000;
        }
        assert(get_eip712_hashed_message([0; 32], 1, altered, 2, 7, 6, 3, false) != expected);
    }
    assert(get_eip712_hashed_message([1; 32], 1, config, 2, 7, 6, 3, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 2, config, 2, 7, 6, 3, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 1, config, 3, 7, 6, 3, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 1, config, 2, 8, 6, 3, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 1, config, 2, 7, 8, 3, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 1, config, 2, 7, 6, 4, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 1, config, 2, 7, 6, 3, true) != expected);
}

// Independently ABI-encoded and signed with secp256k1 private key 1.
fn registration_signature() -> ECRecoverSig {
    ECRecoverSig {
        pub_key_x: [
            121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2, 155, 252,
            219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152,
        ],
        pub_key_y: [
            72, 58, 218, 119, 38, 163, 196, 101, 93, 164, 251, 252, 14, 17, 8, 168, 253, 23, 180,
            72, 166, 133, 84, 25, 156, 71, 208, 143, 251, 16, 212, 184,
        ],
        signature: [
            212, 138, 154, 79, 59, 188, 241, 197, 124, 195, 73, 1, 9, 176, 119, 120, 173, 114, 249,
            202, 94, 150, 112, 20, 112, 123, 234, 209, 105, 61, 209, 177, 70, 169, 186, 189, 241,
            176, 121, 142, 31, 14, 204, 162, 158, 203, 240, 104, 250, 186, 6, 101, 111, 213, 207,
            187, 22, 34, 155, 7, 65, 114, 83, 50,
        ],
    }
}

#[test]
fn signed_eip712_bootstrap_registration() {
    let expected_message = [
        155, 25, 74, 157, 3, 152, 62, 64, 66, 221, 166, 154, 20, 18, 126, 131, 103, 43, 202, 137,
        80, 47, 203, 173, 237, 196, 105, 208, 11, 175, 41, 22,
    ];
    let config = fixture_keystore();
    assert(get_eip712_hashed_message([0; 32], 1, config, 0, 7, 7, 0, true) == expected_message);
    let result = main(
        1,
        7,
        7,
        7,
        0,
        0,
        0,
        0,
        nonce_proof().root,
        [0; 32],
        true,
        config,
        42,
        0,
        std::mem::zeroed(),
        std::mem::zeroed(),
        std::mem::zeroed(),
        Option::some(registration_signature()),
        Option::none(),
    );
    assert(result.registry_leaf == config.get_registry_leaf());
    assert(result.nonce_nullifier == get_nonce_nullifier(42, config.eth_address, 0));
    assert(
        result.update_nullifier == get_registration_update_nullifier(42, config.eth_address, 0, 7),
    );
}

#[test(should_fail)]
fn signed_registration_cannot_change_the_committed_signer() {
    let mut config = fixture_keystore();
    config.signer.address += 1;
    let _ = main(
        1,
        7,
        7,
        7,
        0,
        0,
        0,
        0,
        nonce_proof().root,
        [0; 32],
        true,
        config,
        42,
        0,
        std::mem::zeroed(),
        std::mem::zeroed(),
        std::mem::zeroed(),
        Option::some(registration_signature()),
        Option::none(),
    );
}

fn next_change_signature(is_registering: bool) -> ECRecoverSig {
    let mut signature = registration_signature();
    signature.signature = if is_registering {
        [
            75, 173, 52, 81, 107, 144, 45, 160, 222, 203, 251, 243, 143, 0, 122, 87, 245, 114, 153,
            137, 10, 139, 118, 98, 101, 147, 24, 173, 126, 48, 162, 52, 30, 101, 86, 18, 141, 55,
            38, 170, 245, 21, 27, 223, 149, 130, 94, 227, 14, 131, 6, 164, 101, 97, 206, 45, 108,
            154, 244, 114, 180, 90, 245, 165,
        ]
    } else {
        [
            194, 53, 46, 242, 149, 161, 74, 112, 145, 12, 193, 206, 223, 44, 129, 75, 95, 12, 135,
            158, 58, 130, 211, 103, 10, 10, 221, 178, 185, 71, 121, 147, 21, 177, 63, 216, 201, 112,
            184, 43, 8, 143, 154, 187, 97, 166, 34, 243, 55, 103, 200, 172, 229, 46, 13, 22, 30,
            184, 184, 252, 162, 85, 44, 28,
        ]
    };
    signature
}

fn nonce_proof() -> IMTProof<NULLIFIER_TREE_DEPTH> {
    let key = get_nonce_nullifier(42, fixture_keystore().eth_address, 0);
    let sentinel = hash([0, 1, key, 0]);
    let leaf = hash([key, 0, 0, key]);
    let mut siblings = [0; NULLIFIER_TREE_DEPTH];
    siblings[0] = sentinel;
    IMTProof::new(1, key, 0, 0, key, hash([sentinel, leaf]), siblings)
}

fn exclusion_proof(leaf_index: Field) -> IMTProof<NULLIFIER_TREE_DEPTH> {
    let proof = nonce_proof();
    if std::field::bn254::gt(get_update_nullifier(42, leaf_index, 7), proof.leafKey) {
        proof
    } else {
        let mut siblings = [0; NULLIFIER_TREE_DEPTH];
        siblings[0] = proof.to_leaf_hash(hash);
        IMTProof::new(0, 0, 1, proof.leafKey, 0, proof.root, siblings)
    }
}

#[test]
fn signed_later_registration_uses_an_existing_owner() {
    let owner = KeystoreProof {
        keystore: fixture_keystore(),
        leaf_index: 0,
        registry_siblings: [0; REGISTRY_TREE_DEPTH],
        nullifier_proof: exclusion_proof(0),
    };
    let result = main(
        1,
        8,
        7,
        7,
        owner.keystore.get_registry_leaf(),
        nonce_proof().root,
        0,
        0,
        nonce_proof().root,
        [0; 32],
        true,
        fixture_keystore(),
        42,
        1,
        owner,
        std::mem::zeroed(),
        nonce_proof(),
        Option::some(next_change_signature(true)),
        Option::none(),
    );
    assert(result.registry_leaf == fixture_keystore().get_registry_leaf());
    assert(result.nonce_nullifier == get_nonce_nullifier(42, fixture_keystore().eth_address, 1));
}

#[test]
fn signed_update_nullifies_target_leaf_instead_of_owner_leaf() {
    let mut target = fixture_keystore();
    target.signer.is_owner = false;
    target.signer.address = 456;
    let mut owner_siblings = [0; REGISTRY_TREE_DEPTH];
    owner_siblings[0] = target.get_registry_leaf();
    let owner = KeystoreProof {
        keystore: fixture_keystore(),
        leaf_index: 0,
        registry_siblings: owner_siblings,
        nullifier_proof: exclusion_proof(0),
    };
    let mut target_siblings = [0; REGISTRY_TREE_DEPTH];
    target_siblings[0] = owner.keystore.get_registry_leaf();
    let previous = KeystoreProof {
        keystore: target,
        leaf_index: 1,
        registry_siblings: target_siblings,
        nullifier_proof: exclusion_proof(1),
    };
    let root = hash(
        [owner.keystore.get_registry_leaf(), target.get_registry_leaf()],
    );
    let result = main(
        1,
        8,
        7,
        7,
        root,
        nonce_proof().root,
        root,
        nonce_proof().root,
        nonce_proof().root,
        [0; 32],
        false,
        fixture_keystore(),
        42,
        1,
        owner,
        previous,
        nonce_proof(),
        Option::some(next_change_signature(false)),
        Option::none(),
    );
    assert(result.update_nullifier == get_update_nullifier(42, 1, 7));
    assert(result.update_nullifier != get_update_nullifier(42, 0, 7));
    assert(result.nonce_nullifier == get_nonce_nullifier(42, fixture_keystore().eth_address, 1));
}

#[test(should_fail_with = "signer must be an owner")]
fn signed_later_registration_rejects_non_owner_authorization() {
    let mut config = fixture_keystore();
    config.signer.is_owner = false;
    let owner = KeystoreProof {
        keystore: config,
        leaf_index: 0,
        registry_siblings: [0; REGISTRY_TREE_DEPTH],
        nullifier_proof: exclusion_proof(0),
    };
    let _ = main(
        1,
        8,
        7,
        7,
        config.get_registry_leaf(),
        nonce_proof().root,
        0,
        0,
        nonce_proof().root,
        [0; 32],
        true,
        fixture_keystore(),
        42,
        1,
        owner,
        std::mem::zeroed(),
        nonce_proof(),
        Option::some(next_change_signature(true)),
        Option::none(),
    );
}
