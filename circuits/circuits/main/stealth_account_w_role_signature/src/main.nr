use keystore::KeystoreProof;
use shared::{
    constants::{NULLIFIER_TREE_DEPTH, REGISTRY_TREE_DEPTH},
    hash,
    proofs::RecursiveInnerProof,
    types::NullifyingSecret,
};
use signer::ECRecoverSig;

pub struct AuthorizationResult {
    pub account_address: Field,
    pub authorization_nullifier: Field,
    pub is_owner: bool,
    pub hashed_message_hi: Field,
    pub hashed_message_lo: Field,
}

fn main(
    auth_tree_epoch: pub Field,
    auth_registry_root: pub Field,
    auth_nullifier_root: pub Field,
    hashed_message: [u8; 32],
    blinding: Field,
    nullifying_secret: NullifyingSecret,
    authorization: KeystoreProof<REGISTRY_TREE_DEPTH, NULLIFIER_TREE_DEPTH>,
    signature: Option<ECRecoverSig>,
    auth_proof: Option<RecursiveInnerProof>,
) -> pub AuthorizationResult {
    let is_owner = authorization.keystore.signer.is_owner;
    let (hashed_message_hi, hashed_message_lo) = authorization.authorize(
        auth_registry_root,
        auth_nullifier_root,
        auth_tree_epoch,
        nullifying_secret,
        hashed_message,
        signature,
        auth_proof,
    );
    let account = authorization.keystore.get_account_address();
    let account_address = if blinding == 0 {
        account
    } else {
        hash([account, blinding])
    };
    // Bind both halves of the message, for signature and recursive authorization.
    let authorization_nullifier = hash([
        nullifying_secret,
        account,
        blinding,
        hashed_message_hi,
        hashed_message_lo,
    ]);
    AuthorizationResult {
        account_address,
        authorization_nullifier,
        is_owner,
        hashed_message_hi,
        hashed_message_lo,
    }
}
