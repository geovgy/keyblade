use crate::{
    Keystore,
    KeystoreProof,
    registry::{authorize_owner, register_keystore, update_keystore},
    utils::{
        get_nonce_nullifier, get_registration_update_nullifier, get_update_nullifier,
        verify_previous_nonce,
    },
};
use indexed_merkle_tree::IMTProof;
use shared::{get_nullifier_leaf_key, hash, proofs::RecursiveInnerProof};
use signer::{ECRecoverSig, Signer};

global SECRET: Field = 42;
global ETH_ADDRESS: Field = 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266;
global EPOCH: Field = 7;

fn keystore() -> Keystore {
    Keystore::new(
        ETH_ADDRESS,
        hash([SECRET]),
        Signer::new(ETH_ADDRESS, true, true, 22),
    )
}

fn tail_proof(key: Field, value: Field) -> IMTProof<3> {
    let sentinel = hash([0, 1, key, 0]);
    let leaf = hash([key, 0, 0, value]);
    IMTProof::new(
        1,
        key,
        0,
        0,
        value,
        hash([sentinel, leaf]),
        [sentinel, 0, 0],
    )
}

fn empty_nullifier_tree() -> IMTProof<3> {
    IMTProof::new(0, 0, 0, 0, 0, hash([0, 0, 0, 0]), [0; 3])
}

fn membership(nullifier_proof: IMTProof<3>) -> KeystoreProof<3, 3> {
    KeystoreProof {
        keystore: keystore(),
        leaf_index: 1,
        registry_siblings: [1234, 0, 0],
        nullifier_proof,
    }
}

fn registry_root() -> Field {
    hash([1234, keystore().get_registry_leaf()])
}

// Real ECDSA fixture from the ecrecover dependency, also used in portals.
fn signature_fixture() -> (ECRecoverSig, [u8; 32]) {
    let signature = ECRecoverSig {
        pub_key_x: [
            131, 24, 83, 91, 84, 16, 93, 74, 122, 174, 96, 192, 143, 196, 95, 150, 135, 24, 27, 79,
            223, 198, 37, 189, 26, 117, 63, 167, 57, 127, 237, 117,
        ],
        pub_key_y: [
            53, 71, 241, 28, 168, 105, 102, 70, 242, 243, 172, 176, 142, 49, 1, 106, 250, 194, 62,
            99, 12, 93, 17, 245, 159, 97, 254, 245, 123, 13, 42, 165,
        ],
        signature: [
            57, 17, 112, 239, 241, 30, 64, 157, 170, 50, 85, 145, 156, 69, 226, 85, 147, 164, 10,
            82, 71, 93, 42, 132, 200, 220, 161, 255, 95, 241, 211, 141, 81, 7, 150, 25, 25, 27, 162,
            213, 80, 61, 12, 170, 50, 4, 154, 203, 252, 229, 119, 29, 202, 153, 50, 25, 126, 145,
            245, 23, 136, 75, 29, 177,
        ],
    };
    let message = [
        13, 82, 120, 60, 76, 186, 215, 235, 175, 126, 185, 67, 252, 100, 143, 82, 130, 165, 32, 112,
        68, 47, 193, 141, 141, 209, 109, 219, 47, 203, 175, 102,
    ];
    (signature, message)
}

#[test]
fn bootstrap_registration() {
    let (signature, message) = signature_fixture();
    let change = register_keystore(
        keystore(),
        SECRET,
        0,
        EPOCH,
        0,
        0,
        0,
        membership(empty_nullifier_tree()),
        IMTProof::zero(),
        message,
        Option::some(signature),
        Option::none(),
    );
    assert(change.registry_leaf == keystore().get_registry_leaf());
    assert(change.nonce_nullifier == get_nonce_nullifier(SECRET, ETH_ADDRESS, 0));
    assert(change.update_nullifier == get_registration_update_nullifier(SECRET, ETH_ADDRESS, 0));
}

#[test]
fn later_registration_checks_nonce_and_active_owner() {
    let nonce_proof = tail_proof(
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
    );
    let owner = owner_with_nonce_tree(nonce_proof);
    let (signature, message) = signature_fixture();
    let change = register_keystore(
        keystore(),
        SECRET,
        1,
        EPOCH,
        registry_root(),
        nonce_proof.root,
        nonce_proof.root,
        owner,
        nonce_proof,
        message,
        Option::some(signature),
        Option::none(),
    );
    assert(change.nonce_nullifier == get_nonce_nullifier(SECRET, ETH_ADDRESS, 1));
    assert(change.update_nullifier == get_registration_update_nullifier(SECRET, ETH_ADDRESS, 1));
}

#[test]
fn previous_nonce_and_owner_can_be_in_different_nullifier_trees() {
    let key = get_nonce_nullifier(SECRET, ETH_ADDRESS, 0);
    let nonce_proof = tail_proof(key, key);
    let owner = membership(empty_nullifier_tree());
    let (signature, message) = signature_fixture();
    let change = register_keystore(
        keystore(),
        SECRET,
        1,
        EPOCH,
        registry_root(),
        owner.nullifier_proof.root,
        nonce_proof.root,
        owner,
        nonce_proof,
        message,
        Option::some(signature),
        Option::none(),
    );
    assert(change.nonce_nullifier == get_nonce_nullifier(SECRET, ETH_ADDRESS, 1));
}

fn owner_with_nonce_tree(nonce_proof: IMTProof<3>) -> KeystoreProof<3, 3> {
    let excluded_key = get_nullifier_leaf_key(EPOCH, get_update_nullifier(SECRET, 1));
    let predecessor = if std::field::bn254::gt(excluded_key, nonce_proof.leafKey) {
        nonce_proof
    } else {
        let leaf = nonce_proof.to_leaf_hash(hash);
        IMTProof::new(
            0,
            0,
            1,
            nonce_proof.leafKey,
            0,
            nonce_proof.root,
            [leaf, 0, 0],
        )
    };
    membership(predecessor)
}

#[test]
fn update_returns_the_raw_nullifier_for_the_replaced_leaf() {
    let nonce_proof = tail_proof(
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
    );
    let owner = owner_with_nonce_tree(nonce_proof);
    let (signature, message) = signature_fixture();
    let mut replacement = keystore();
    replacement.signer.address = 456;
    replacement.signer.is_owner = false;
    replacement.signer.ecdsa_enabled = false;
    replacement.signer.auth_proof_vk_hash = 789;
    let change = update_keystore(
        replacement,
        SECRET,
        1,
        EPOCH,
        registry_root(),
        nonce_proof.root,
        owner,
        EPOCH,
        registry_root(),
        nonce_proof.root,
        nonce_proof.root,
        owner,
        nonce_proof,
        message,
        Option::some(signature),
        Option::none(),
    );
    assert(change.registry_leaf == replacement.get_registry_leaf());
    assert(change.nonce_nullifier == get_nonce_nullifier(SECRET, ETH_ADDRESS, 1));
    assert(change.update_nullifier == get_update_nullifier(SECRET, owner.leaf_index));
}

#[test(should_fail_with = "previous nonce key mismatch")]
fn cannot_skip_a_nonce() {
    let previous = tail_proof(
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
    );
    verify_previous_nonce(previous.root, SECRET, ETH_ADDRESS, 2, previous);
}

#[test(should_fail_with = "previous nonce root mismatch")]
fn nonce_membership_is_bound_to_the_public_root() {
    let previous = tail_proof(
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
    );
    verify_previous_nonce(previous.root + 1, SECRET, ETH_ADDRESS, 1, previous);
}

#[test(should_fail_with = "indexed merkle tree mismatch root")]
fn previous_nonce_must_actually_be_in_the_tree() {
    let mut previous = tail_proof(
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
        get_nonce_nullifier(SECRET, ETH_ADDRESS, 0),
    );
    previous.siblings[0] += 1;
    verify_previous_nonce(previous.root, SECRET, ETH_ADDRESS, 1, previous);
}

#[test(should_fail_with = "previous nonce value mismatch")]
fn nonce_membership_commits_to_the_value() {
    let key = get_nonce_nullifier(SECRET, ETH_ADDRESS, 0);
    let previous = tail_proof(key, key + 1);
    verify_previous_nonce(previous.root, SECRET, ETH_ADDRESS, 1, previous);
}

#[test(should_fail_with = "previous nonce key mismatch")]
fn nonce_from_another_ethereum_address_is_rejected() {
    let key = get_nonce_nullifier(SECRET, ETH_ADDRESS + 1, 0);
    let previous = tail_proof(key, key);
    verify_previous_nonce(previous.root, SECRET, ETH_ADDRESS, 1, previous);
}

#[test(should_fail_with = "nullifying secret does not match keystore")]
fn cannot_choose_another_secret_to_evade_revocation() {
    let proof = membership(empty_nullifier_tree());
    proof.verify_active(registry_root(), proof.nullifier_proof.root, EPOCH, SECRET + 1);
}

#[test(should_fail_with = "nullifier root mismatch")]
fn cannot_choose_another_nullifier_root() {
    let proof = membership(empty_nullifier_tree());
    proof.verify_active(registry_root(), proof.nullifier_proof.root + 1, EPOCH, SECRET);
}

#[test(should_fail_with = "Merkle leaf index exceeds path depth")]
fn cannot_alias_a_leaf_index_to_evade_revocation() {
    let mut proof = membership(empty_nullifier_tree());
    proof.leaf_index = 3;
    proof.verify_active(registry_root(), proof.nullifier_proof.root, EPOCH, SECRET);
}

#[test(should_fail_with = "Merkle leaf index exceeds u32")]
fn cannot_truncate_a_leaf_index_to_evade_revocation() {
    let mut proof = membership(empty_nullifier_tree());
    proof.leaf_index += 0x100000000;
    proof.verify_active(registry_root(), proof.nullifier_proof.root, EPOCH, SECRET);
}

#[test(should_fail)]
fn revoked_leaf_cannot_authorize() {
    let nullifier = get_nullifier_leaf_key(EPOCH, get_update_nullifier(SECRET, 1));
    let proof = membership(tail_proof(nullifier, nullifier));
    let (signature, message) = signature_fixture();
    let _ = proof.authorize(
        registry_root(),
        proof.nullifier_proof.root,
        EPOCH,
        SECRET,
        message,
        Option::some(signature),
        Option::none(),
    );
}

#[test]
fn revocation_for_another_epoch_does_not_revoke_this_leaf() {
    let raw_nullifier = get_update_nullifier(SECRET, 1);
    let current_key = get_nullifier_leaf_key(EPOCH, raw_nullifier);
    let other_epoch_key = get_nullifier_leaf_key(EPOCH + 1, raw_nullifier);
    let stored = tail_proof(other_epoch_key, other_epoch_key);
    let predecessor = if std::field::bn254::gt(current_key, other_epoch_key) {
        stored
    } else {
        IMTProof::new(
            0,
            0,
            1,
            other_epoch_key,
            0,
            stored.root,
            [stored.to_leaf_hash(hash), 0, 0],
        )
    };
    membership(predecessor).verify_active(registry_root(), stored.root, EPOCH, SECRET);
}

#[test(should_fail_with = "Merkle leaf membership check failed")]
fn cannot_enable_ecdsa_against_committed_policy() {
    let mut proof = membership(empty_nullifier_tree());
    proof.keystore.signer.ecdsa_enabled = false;
    proof.verify_active(registry_root(), proof.nullifier_proof.root, EPOCH, SECRET);
}

#[test(should_fail_with = "signer must be an owner")]
fn non_owner_cannot_change_a_keystore() {
    let mut owner = membership(empty_nullifier_tree());
    owner.keystore.signer.is_owner = false;
    authorize_owner(
        keystore(),
        owner,
        registry_root(),
        owner.nullifier_proof.root,
        EPOCH,
        SECRET,
        [0; 32],
        Option::none(),
        Option::none(),
    );
}

#[test(should_fail_with = "owner belongs to another account")]
fn owner_from_another_account_cannot_change_a_keystore() {
    let mut owner = membership(empty_nullifier_tree());
    owner.keystore.eth_address += 1;
    authorize_owner(
        keystore(),
        owner,
        registry_root(),
        owner.nullifier_proof.root,
        EPOCH,
        SECRET,
        [0; 32],
        Option::none(),
        Option::none(),
    );
}

#[test(should_fail_with = "ecrecover is disabled")]
fn disabled_ecdsa_cannot_authorize() {
    let mut signer = keystore().signer;
    signer.ecdsa_enabled = false;
    let (signature, message) = signature_fixture();
    let _ = signer.verify_auth(message, Option::some(signature), Option::none());
}

#[test(should_fail_with = "auth proof verification key hash mismatch")]
fn recursive_auth_is_bound_to_the_committed_vk() {
    let mut proof: RecursiveInnerProof = std::mem::zeroed();
    proof.vk_hash = keystore().signer.auth_proof_vk_hash + 1;
    let _ = keystore().signer.verify_auth([0; 32], Option::none(), Option::some(proof));
}
