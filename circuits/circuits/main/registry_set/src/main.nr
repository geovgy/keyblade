use keystore::{Keystore, utils::{StealthAccount, compute_stealth_address, get_account_nullifier}};
use signer::Signer;
use eip712;
use merkle::hash;
use ecrecover::ecrecover;

struct SignerPermission {
    address: Field, // Restrict signer to only update keystore of this address (0 = any)
    chain_id: Field, // 0 = all
    valid_until: u32, // 0 = infinite
    keystore_root: Field // Restrict signer to only update to this keystore root (0 = any)
}

// EIP712 struct signed by `eth_address` or keystore signer to register/update account
// Once registered, only `keystore_root` can be updated
// struct AccountConfig {
//     chain_id: Field,
//     address: Field,
//     keystore_root: Field,
// }

global ACCOUNT_CONFIG_TYPEHASH: [u8; 32] = [0; 32]; // TODO: Compute and set actual typehash

fn get_eip712_hashed_message(eip712_domain: [u8; 32], struct_typehash: [u8; 32], chain_id: Field, address: Field, keystore_root: Field) -> [u8; 32] {
    let chain_id_bytes: [u8; 4] = chain_id.to_be_bytes();
    let address_bytes: [u8; 20] = address.to_be_bytes();
    let keystore_root_bytes: [u8; 32] = keystore_root.to_be_bytes();

    // abi.encode(...) for the struct fields, excluding the typehash prefix that
    // `to_struct_hash` prepends internally.
    let mut encoded: [u8; 56] = [0; 56];
    for i in 0..32 {
        if i < 4 { encoded[i] = chain_id_bytes[i]; }
        if i < 20 { encoded[4 + i] = address_bytes[i]; }
        encoded[24 + i] = keystore_root_bytes[i];
    }

    let struct_hash = eip712::to_struct_hash(struct_typehash, encoded);
    eip712::hash_typed_data_v4(eip712_domain, struct_hash)
}

fn register_keystore(
    chain_id: Field, // pub
    tree_number: Field,
    id: Field,
    eth_address: Field,
    account_root: Field,
    message: [u8; 32],
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 64],
) -> (Field, Field, Field) { // Outputs the registry leaf and the nullifier hash
    let mut address = ecrecover(pub_key_x, pub_key_y, signature, message);
    assert(address == eth_address, "Invalid ecrecover");
    assert(account_root != 0, "Invalid keystore root");
    if id != 0 {
        let id_bytes: [u8; 32] = id.to_be_bytes();
        let eth_address_bytes: [u8; 20] = eth_address.to_be_bytes();
        address = compute_stealth_address(id_bytes, eth_address_bytes);
    }
    let account = hash([chain_id, address]);
    
    let registry_leaf = hash([account, account_root]);
    let nullifier = get_account_nullifier(id, account, std::field::bytes32_to_field(pub_key_x), std::field::bytes32_to_field(pub_key_y));
    let dummy_nullifier_leaf = hash([tree_number, account, nullifier]);
    (registry_leaf, nullifier, dummy_nullifier_leaf)
}

fn update_keystore(
    enforce_permission: bool,
    timestamp: u32,
    chain_id: Field, // pub
    tree_number: Field,
    old_registry_root: Field, // pub
    old_nullifier_root: Field, // pub
    address: Field,
    admin: Option<StealthAccount>,
    new_account_root: Field,
    old_account_root: Field,
    message: [u8; 32],
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 64],
    signer_scheme: u8,
    signer_role: Field,
    signer_permission: SignerPermission,
    auth_account_root: Field,
    auth_registry_root: Field,
    auth_nullifier_root: Field,
    auth_account_index: Field,
    auth_account_siblings: [Field; 20],
    auth_registry_index: Field,
    auth_registry_siblings: [Field; 32],
    auth_nullifier_low_idx: u32,
    auth_nullifier_low_value: Field,
    auth_nullifier_next_idx: u32,
    auth_nullifier_next_value: Field,
    auth_nullifier_siblings: [Field; 64],
    old_registry_index: Field,
    old_registry_siblings: [Field; 32],
    old_nullifier_low_idx: u32,
    old_nullifier_low_value: Field,
    old_nullifier_next_idx: u32,
    old_nullifier_next_value: Field,
    old_nullifier_siblings: [Field; 64]
) -> (Field, Field, Field, Field) {
    let account = hash([chain_id, address]);
    let mut auth_account = account;
    let is_admin = admin.is_some();
    
    let old_keystore = Keystore::new(
        account,
        old_account_root,
        old_registry_root,
        old_nullifier_root
    );
    
    if is_admin {
        let id_bytes: [u8; 32] = admin.unwrap().id.to_be_bytes();
        let addr_bytes: [u8; 20] = admin.unwrap().origin_address.to_be_bytes();
        let computed_stealth_addr = compute_stealth_address(id_bytes, addr_bytes);
        assert(address == computed_stealth_addr, "address and computed stealth address mismatch");
        auth_account = hash([chain_id, admin.unwrap().origin_address]);
    }

    let signer = Signer::new(
        pub_key_x, 
        pub_key_y, 
        signer_scheme, 
        signer_role
    );
    let auth_keystore = Keystore::new(
        auth_account,
        auth_account_root,
        auth_registry_root,
        auth_nullifier_root
    );
    auth_keystore.verify_signature(
        signer, 
        signature, 
        message, 
        auth_account_index, 
        auth_account_siblings, 
        auth_registry_index, 
        auth_registry_siblings,
        auth_nullifier_low_idx,
        auth_nullifier_low_value,
        auth_nullifier_next_idx,
        auth_nullifier_next_value,
        auth_nullifier_siblings,
    );

    let old_keystore = Keystore::new(
        account,
        old_account_root,
        old_registry_root,
        old_nullifier_root
    );

    if (!is_admin) {
        // Verify old keystore is valid
        old_keystore.verify_account_in_registry(old_registry_index, old_registry_siblings);
        old_keystore.verify_exclusion_from_nullifier_tree(old_registry_index, old_nullifier_low_idx, old_nullifier_low_value, old_nullifier_next_idx, old_nullifier_next_value, old_nullifier_siblings);
    }

    let new_keystore = Keystore::new(
        account,
        new_account_root,
        old_registry_root,
        old_nullifier_root
    );

    // Verify signer permission
    let role_bytes: [u8; 32] = signer_role.to_be_bytes();
    if (enforce_permission) {
        let hashedPermission = hash([signer_permission.chain_id, signer_permission.valid_until as Field, signer_permission.keystore_root]);
        let hashedPermission_bytes: [u8; 32] = hashedPermission.to_be_bytes();
        for i in 0..20 {
            assert(role_bytes[i + 12] == hashedPermission_bytes[i], "Invalid signer permission");
        }
        if (signer_permission.address != 0) {
            assert(signer_permission.address == address, "Signer permission address and address do not match");
        }
        // Check validity
        if (signer_permission.valid_until != 0) {
            assert(signer_permission.valid_until >= timestamp, "Signer permission valid until is less than timestamp");
        }
        if (signer_permission.chain_id != 0) {
            assert(signer_permission.chain_id == chain_id, "Signer permission chain id and chain id do not match");
        }
        if (signer_permission.keystore_root != 0) {
            assert(signer_permission.keystore_root == new_account_root, "Signer permission keystore root and new account root do not match");
        }
    }

    // Returns the nullifier hash to be added to the nullifier tree
    let nullifier_leaf = old_keystore.get_nullifier(old_registry_index);
    let registry_leaf = new_keystore.get_registry_leaf();
    let dummy_register_nullifier = hash([tree_number, account, nullifier_leaf]);
    (role_bytes[0] as Field, registry_leaf, dummy_register_nullifier, nullifier_leaf)
}

fn main(
    eip712_domain: [u8; 32],
    is_registering: bool,
    chain_id: pub Field, // pub
    timestamp: pub u32, // pub
    enforce_permission: pub bool,
    new_tree_number: pub Field,
    old_tree_number: pub Field,
    auth_registry_root: pub Field, // pub
    auth_nullifier_root: pub Field, // pub
    old_registry_root: pub Field, // pub
    old_nullifier_root: pub Field, // pub
    address: Field,
    admin: Option<StealthAccount>,
    new_account_root: Field, // new account root to be registered/updated to
    old_account_root: Field, // old account root to be updated from
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 64],
    signer_scheme: u8,
    signer_role: Field,
    signer_permission: SignerPermission,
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
    old_registry_index: Field,
    old_registry_siblings: [Field; 32],
    old_nullifier_low_idx: u32,
    old_nullifier_low_value: Field,
    old_nullifier_next_idx: u32,
    old_nullifier_next_value: Field,
    old_nullifier_siblings: [Field; 64],
) -> pub (Field, Field, Field, Field, Field, Field) {
    // Compute EIP712 message for account config
    // Note: Domain hash should be either a public input from contract or a circuit constant added post-deployment of contract

    // Split 256-bit hash into two 128-bit halves for public output
    // Each half fits safely within the BN254 scalar field
    let mut eip712_domain_hi_bytes: [u8; 16] = [0; 16];
    let mut eip712_domain_lo_bytes: [u8; 16] = [0; 16];
    for i in 0..16 {
        eip712_domain_hi_bytes[i] = eip712_domain[i];
        eip712_domain_lo_bytes[i] = eip712_domain[i + 16];
    }
    let eip712_domain_hi = Field::from_be_bytes(eip712_domain_hi_bytes);
    let eip712_domain_lo = Field::from_be_bytes(eip712_domain_lo_bytes);
    let message = get_eip712_hashed_message(
        eip712_domain, 
        ACCOUNT_CONFIG_TYPEHASH,
        chain_id,
        address, 
        new_account_root
    );
    if is_registering {
        assert(new_tree_number == old_tree_number, "Mismatch registration tree numbers");
        let mut id = 0;
        let mut eth_address = address;
        if admin.is_some() {
            let stealth_account = admin.unwrap();
            id = stealth_account.id;
            eth_address = stealth_account.origin_address;
        }
        // Register keystore
        let (registry_leaf, register_nullifier, dummy_update_nullifier) = register_keystore(
            chain_id,
            new_tree_number,
            id,
            eth_address,
            new_account_root,
            message,
            pub_key_x,
            pub_key_y,
            signature,
        );
        let role_bytes: [u8; 32] = signer_role.to_be_bytes();
        (role_bytes[0] as Field, registry_leaf, register_nullifier, dummy_update_nullifier, eip712_domain_hi, eip712_domain_lo)
    } else {
        // Update keystore (as account or admin)
        let (role, registry_leaf, dummy_register_nullifier, update_nullifier) = update_keystore(
            enforce_permission,
            timestamp, 
            chain_id, 
            old_tree_number, 
            old_registry_root, 
            old_nullifier_root, 
            address, 
            admin,
            new_account_root, 
            old_account_root,
            message,
            pub_key_x, 
            pub_key_y, 
            signature, 
            signer_scheme, 
            signer_role,
            signer_permission,
            auth_account_root,
            auth_registry_root,
            auth_nullifier_root,
            auth_account_index,
            auth_account_siblings,
            auth_registry_index,
            auth_registry_siblings,
            auth_nullifier_low_idx,
            auth_nullifier_low_value,
            auth_nullifier_next_idx,
            auth_nullifier_next_value,
            auth_nullifier_siblings,
            old_registry_index,
            old_registry_siblings,
            old_nullifier_low_idx,
            old_nullifier_low_value,
            old_nullifier_next_idx,
            old_nullifier_next_value,
            old_nullifier_siblings
        );
        (role, registry_leaf, dummy_register_nullifier, update_nullifier, eip712_domain_hi, eip712_domain_lo)
    }
}