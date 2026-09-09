use poseidon::poseidon2::Poseidon2;
use keystore::Keystore;
use signer::Signer;

fn hasher<let N: u32>(inputs: [Field; N]) -> Field {
    Poseidon2::hash(inputs, N)
}

fn main(
    enforce_permission: pub bool,
    registry_root: pub Field,
    nullifier_root: pub Field,
    hashed_message: pub Field,
    account_address: Field,
    blinding_or_sub_account_id: Field, // Allows account to sign privately as a stealth account or on behalf of a registered sub account
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 96],
    signer_scheme: u8,
    signer_role: Field,
    account_root: Field,
    account_index: Field,
    account_siblings: [Field; 20],
    registry_index: Field,
    registry_siblings: [Field; 32],
    nullifier_low_idx: u32,
    nullifier_low_value: Field,
    nullifier_next_idx: u32,
    nullifier_next_value: Field,
    nullifier_siblings: [Field; 64]
) -> pub (Field, Field, Field, Field) { // (blinded hash of account, signature nullifier, account ACL role, role permission)
    // Verify signer and account in registry
    let signer = Signer::new(
        pub_key_x, 
        pub_key_y, 
        signer_scheme, 
        signer_role
    );
    let keystore = Keystore::new(
        account_address,
        account_root,
        registry_root,
        nullifier_root,
        hasher,
        hasher
    );
    keystore.verify_signature(
        signer, 
        signature, 
        hashed_message, 
        account_index, 
        account_siblings, 
        registry_index, 
        registry_siblings,
        nullifier_low_idx,
        nullifier_low_value,
        nullifier_next_idx,
        nullifier_next_value,
        nullifier_siblings
    );
    let mut signature_field = [0; 96];
    for i in 0..96 {
        signature_field[i] = signature[i] as Field;
    }
    let signature_hash = hasher(signature_field);
    let role_bytes: [u8; 32] = signer_role.to_be_bytes();
    let mut permission_bytes = [0; 32];
    if (enforce_permission) {
        for i in 0..20 {
            permission_bytes[i + 12] = role_bytes[i + 12];
        }
    }
    let permission: Field = Field::from_be_bytes(permission_bytes);
    let sig_nullifier = hasher([account_address, blinding_or_sub_account_id, hashed_message, signature_hash]);
    let mut account_hash = account_address;
    if (blinding_or_sub_account_id != 0) {
        account_hash = hasher([account_address, blinding_or_sub_account_id]);
    }
    (account_hash, sig_nullifier, role_bytes[1] as Field, permission)
}
