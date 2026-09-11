use keystore::{Keystore, utils::{StealthAccount, compute_stealth_address}};
use signer::Signer;
use merkle::hash;

fn main(
    enforce_permission: pub bool,
    auth_registry_root: pub Field,
    auth_nullifier_root: pub Field,
    hashed_message: [u8; 32],
    blinding: Field,
    chain_id: Field,
    address: Field,
    admin: Option<StealthAccount>,
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 64],
    signer_scheme: u8,
    signer_role: Field,
    account_root: Field,
    auth_account_root: Field,
    auth_account_index: Field,
    auth_account_siblings: [Field; 20],
    auth_registry_index: Field,
    auth_registry_siblings: [Field; 32],
    auth_nullifier_low_idx: u32,
    auth_nullifier_low_value: Field,
    auth_nullifier_next_idx: u32,
    auth_nullifier_next_value: Field,
    auth_nullifier_siblings: [Field; 64],
    registry_root: pub Field,
    registry_index: Field,
    registry_siblings: [Field; 32],
) -> pub (Field, Field, Field, Field, Field, Field) { // (blinded hash of account, signature nullifier, account ACL role, role permission)
    // Verify signer and account in registry
    let signer = Signer::new(
        pub_key_x, 
        pub_key_y, 
        signer_scheme, 
        signer_role
    );
    let account = hash([chain_id, address]);
    let mut auth_account = account;
    if admin.is_some() {
        let id: [u8; 32] = admin.unwrap().id.to_be_bytes();
        let eth_address = admin.unwrap().origin_address;
        let addr_bytes: [u8; 20] = eth_address.to_be_bytes();
        // Validate admin of account
        let computed_stealth_addr = compute_stealth_address(id, addr_bytes);
        assert(computed_stealth_addr == address, "account address and computed account address mismatch");
        auth_account = hash([chain_id, eth_address]);

        // Validate account in registry
        // Note: No need to check in nullifier tree as admin. That's only for confirming valid keystore signer.
        let keystore = Keystore::new(account, account_root, registry_root, 0);
        keystore.verify_account_in_registry(registry_index, registry_siblings)
    }
    let auth_keystore = Keystore::new(
        auth_account,
        auth_account_root,
        auth_registry_root,
        auth_nullifier_root,
    );
    auth_keystore.verify_signature(
        signer, 
        signature, 
        hashed_message, 
        auth_account_index, 
        auth_account_siblings, 
        auth_registry_index, 
        auth_registry_siblings,
        auth_nullifier_low_idx,
        auth_nullifier_low_value,
        auth_nullifier_next_idx,
        auth_nullifier_next_value,
        auth_nullifier_siblings
    );

    // Split 256-bit hash into two 128-bit halves for public output
    // Each half fits safely within the BN254 scalar field
    let mut hashed_message_hi: [u8; 16] = [0; 16];
    let mut hashed_message_lo: [u8; 16] = [0; 16];
    for i in 0..16 {
        hashed_message_hi[i] = hashed_message[i];
        hashed_message_lo[i] = hashed_message[i + 16];
    }

    let mut signature_field = [0; 64];
    for i in 0..64 {
        signature_field[i] = signature[i] as Field;
    }
    let signature_hash = hash(signature_field);
    let role_bytes: [u8; 32] = signer_role.to_be_bytes();
    let mut permission_bytes = [0; 32];
    if (enforce_permission) {
        for i in 0..20 {
            permission_bytes[i + 12] = role_bytes[i + 12];
        }
    }
    let permission: Field = Field::from_be_bytes(permission_bytes);
    let message = std::field::bytes32_to_field(hashed_message);
    let sig_nullifier = hash([account, blinding, auth_account, message, signature_hash]);
    let mut account_hash = account;
    if (blinding != 0) {
        let blinding_bytes: [u8; 32] = blinding.to_be_bytes();
        let addr_bytes: [u8; 20] = address.to_be_bytes();
        account_hash = compute_stealth_address(blinding_bytes, addr_bytes);
        account_hash = hash([chain_id, account_hash]);
    }
    (account_hash, sig_nullifier, role_bytes[1] as Field, permission, Field::from_be_bytes(hashed_message_hi), Field::from_be_bytes(hashed_message_lo))
}
