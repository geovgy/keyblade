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
    let schema = "AccountConfig(uint256 chainId,uint256 account,uint256 keystoreLeaf,uint256 nonce,uint256 previousTreeEpoch,uint256 previousLeafIndex,bool isRegistering)";
    assert(keccak256(schema.as_bytes(), 152) == ACCOUNT_CONFIG_TYPEHASH);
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
    let expected = get_eip712_hashed_message([0; 32], 1, config, 2, 6, 3, false);
    for i in 0..8 {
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
        if i == 7 {
            altered.signer.permission_hash += 1;
        }
        assert(get_eip712_hashed_message([0; 32], 1, altered, 2, 6, 3, false) != expected);
    }
    assert(get_eip712_hashed_message([1; 32], 1, config, 2, 6, 3, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 2, config, 2, 6, 3, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 1, config, 3, 6, 3, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 1, config, 2, 8, 3, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 1, config, 2, 6, 4, false) != expected);
    assert(get_eip712_hashed_message([0; 32], 1, config, 2, 6, 3, true) != expected);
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
            106, 69, 66, 231, 40, 73, 176, 54, 220, 30, 146, 118, 21, 250, 125, 165, 7, 98, 201, 74,
            249, 74, 64, 15, 150, 118, 81, 207, 217, 186, 72, 54, 6, 53, 27, 133, 127, 34, 56, 179,
            1, 165, 139, 142, 254, 110, 4, 140, 167, 105, 239, 229, 149, 177, 10, 67, 11, 2, 159,
            253, 89, 66, 187, 121,
        ],
    }
}

#[test]
fn signed_eip712_bootstrap_registration() {
    let expected_message = [
        183, 252, 189, 183, 3, 0, 10, 31, 129, 63, 186, 125, 145, 187, 79, 244, 166, 203, 169, 88,
        152, 90, 192, 45, 45, 39, 148, 166, 54, 244, 212, 72,
    ];
    let config = fixture_keystore();
    assert(get_eip712_hashed_message([0; 32], 1, config, 0, 7, 0, true) == expected_message);
    let result = main(
        1,
        7,
        7,
        0,
        0,
        0,
        0,
        7,
        123,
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
    assert(result.auth_roots_hash == hash([7, 0, 0]));
    assert(result.previous_roots_hash == hash([7, 0, 0]));
    assert(result.nonce_roots_hash == hash([7, 123, nonce_proof().root]));
    assert(result.registry_leaf == config.get_registry_leaf());
    assert(result.nonce_nullifier == get_nonce_nullifier(42, config.eth_address, 0));
    assert(result.update_nullifier == get_registration_update_nullifier(42, config.eth_address, 0));
}

#[test(should_fail)]
fn signed_registration_cannot_change_the_committed_signer() {
    let mut config = fixture_keystore();
    config.signer.address += 1;
    let _ = main(
        1,
        7,
        7,
        0,
        0,
        0,
        0,
        7,
        123,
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
            211, 154, 97, 38, 87, 40, 64, 65, 181, 173, 17, 33, 92, 138, 68, 233, 206, 1, 220, 107,
            112, 166, 252, 83, 220, 243, 161, 119, 206, 200, 151, 215, 122, 230, 1, 42, 53, 145, 54,
            157, 4, 65, 28, 238, 154, 76, 19, 92, 220, 149, 151, 128, 180, 35, 179, 100, 118, 52,
            98, 143, 237, 114, 119, 214,
        ]
    } else {
        [
            89, 173, 47, 15, 13, 104, 229, 177, 150, 247, 231, 146, 111, 141, 108, 116, 220, 85, 10,
            15, 78, 208, 58, 175, 29, 234, 150, 55, 112, 107, 10, 105, 36, 55, 131, 40, 88, 7, 204,
            131, 151, 182, 170, 105, 238, 251, 34, 100, 101, 207, 124, 58, 45, 114, 95, 204, 251,
            119, 27, 67, 33, 218, 13, 252,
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
    if std::field::bn254::gt(
        get_update_nullifier(42, leaf_index),
        proof.leafKey,
    ) {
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
        registry_size: 1,
        registry_siblings: [0; REGISTRY_TREE_DEPTH],
        nullifier_proof: exclusion_proof(0),
    };
    let result = main(
        1,
        7,
        7,
        owner.keystore.get_registry_leaf(),
        nonce_proof().root,
        0,
        0,
        7,
        123,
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
        registry_size: 2,
        registry_siblings: owner_siblings,
        nullifier_proof: exclusion_proof(0),
    };
    let mut target_siblings = [0; REGISTRY_TREE_DEPTH];
    target_siblings[0] = owner.keystore.get_registry_leaf();
    let previous = KeystoreProof {
        keystore: target,
        leaf_index: 1,
        registry_size: 2,
        registry_siblings: target_siblings,
        nullifier_proof: exclusion_proof(1),
    };
    let root = hash([owner.keystore.get_registry_leaf(), target.get_registry_leaf()]);
    let result = main(
        1,
        7,
        7,
        root,
        nonce_proof().root,
        root,
        nonce_proof().root,
        7,
        123,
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
    assert(result.update_nullifier == get_update_nullifier(42, 1));
    assert(result.update_nullifier != get_update_nullifier(42, 0));
    assert(result.nonce_nullifier == get_nonce_nullifier(42, fixture_keystore().eth_address, 1));
}

#[test(should_fail_with = "signer must be an owner")]
fn signed_later_registration_rejects_non_owner_authorization() {
    let mut config = fixture_keystore();
    config.signer.is_owner = false;
    let owner = KeystoreProof {
        keystore: config,
        leaf_index: 0,
        registry_size: 1,
        registry_siblings: [0; REGISTRY_TREE_DEPTH],
        nullifier_proof: exclusion_proof(0),
    };
    let _ = main(
        1,
        7,
        7,
        config.get_registry_leaf(),
        nonce_proof().root,
        0,
        0,
        7,
        123,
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

fn unauthorized_update(nonce: Field) {
    let _ = main(
        1,
        7,
        7,
        0,
        0,
        0,
        0,
        7,
        0,
        0,
        [0; 32],
        false,
        fixture_keystore(),
        42,
        nonce,
        std::mem::zeroed(),
        std::mem::zeroed(),
        std::mem::zeroed(),
        Option::none(),
        Option::none(),
    );
}

#[test(should_fail_with = "updates require a previous nonce")]
fn update_cannot_use_the_bootstrap_authorization_branch() {
    unauthorized_update(0);
}

#[test(should_fail_with = "signer must be an owner")]
fn update_requires_owner_authorization_before_changing_the_leaf() {
    unauthorized_update(1);
}
