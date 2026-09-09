use keystore::Keystore;
use signer::Signer;
// use eip712;
use merkle::hash;
use ecrecover::ecrecover;

struct SignerPermission {
    address: Field, // Restrict signer to only update keystore of this address (0 = any)
    chain_id: Field, // 0 = all
    start_time: u32, // 0 = now
    expiry_time: u32, // 0 = infinite
    keystore_root: Field // Restrict signer to only update to this keystore root (0 = any)
}

// EIP712 struct signed by `eth_address` or keystore signer to register/update account
// Once registered, only `keystore_root` can be updated
// struct Account {
//     id: Field, // multiple IDs can be associated with the same address
//     eth_address: Field,
//     admin: Field, // provides another keystore account root access
//     keystore_root: Field,
//     chain_id: Field,
// }

fn get_account_nullifier(id: Field, address: Field, pubkey_x: Field, pubkey_y: Field) -> Field {
    hash([id, address, pubkey_x, pubkey_y])
}

fn get_account(chain_id: Field, id: Field, eth_address: Field, admin: Field) -> Field {
    let account_id = get_account_id(id, admin);
    let account = hash([eth_address, account_id]);
    hash([chain_id, account])
}

fn get_account_id(id: Field, admin: Field) -> Field {
    hash([id, admin])
}

fn register_keystore(
    chain_id: Field, // pub
    tree_number: Field,
    id: Field,
    eth_address: Field,
    admin_account: Field,
    account_root: Field,
    message: [u8; 32],
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 64],
) -> (Field, Field, Field) { // Outputs the registry leaf and the nullifier hash
    let mut address = ecrecover(pub_key_x, pub_key_y, signature, message);
    assert(address == eth_address, "Invalid ecrecover");
    assert(account_root != 0, "Invalid keystore root");
    address = get_account(chain_id, id, eth_address, admin_account);
    
    let registry_leaf = hash([address, account_root]);
    let nullifier = get_account_nullifier(id, address, std::field::bytes32_to_field(pub_key_x), std::field::bytes32_to_field(pub_key_y));
    let dummy_nullifier_leaf = hash([tree_number, address, nullifier]);
    (registry_leaf, nullifier, dummy_nullifier_leaf)
}

fn update_keystore(
    is_admin: bool,
    enforce_permission: bool,
    timestamp: u32,
    chain_id: Field, // pub
    tree_number: Field,
    old_registry_root: Field, // pub
    old_nullifier_root: Field, // pub
    account: Field,
    id: Field,
    eth_address: Field,
    admin: Field,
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
    let mut auth_account = account;
    if is_admin {
        let computed_account = get_account(chain_id, id, eth_address, admin);
        assert(computed_account == account, "account address and computed account address mismatch");
        auth_account = admin;
    }
    // let message = hash([chain_id, address, account_root]);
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
        let hashedPermission = hash([signer_permission.chain_id, signer_permission.start_time as Field, signer_permission.expiry_time as Field, signer_permission.keystore_root]);
        let hashedPermission_bytes: [u8; 32] = hashedPermission.to_be_bytes();
        for i in 0..20 {
            assert(role_bytes[i + 12] == hashedPermission_bytes[i], "Invalid signer permission");
        }
        if (signer_permission.address != 0) {
            assert(signer_permission.address == account, "Signer permission address and stealth address do not match");
        }
        // Check timestamps
        if (signer_permission.start_time != 0) {
            assert(signer_permission.start_time <= timestamp, "Signer permission start time is in the future");
        }
        if (signer_permission.expiry_time != 0) {
            assert(signer_permission.expiry_time >= timestamp, "Signer permission expiry time is in the past");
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
    is_registering: bool,
    is_admin: bool,
    enforce_permission: pub bool,
    timestamp: pub u32, // pub
    chain_id: pub Field, // pub
    tree_number: pub Field,
    auth_registry_root: pub Field, // pub
    auth_nullifier_root: pub Field, // pub
    old_registry_root: pub Field, // pub
    old_nullifier_root: pub Field, // pub
    id: Field,
    account: Field,
    eth_address: Field,
    admin: Field,
    new_account_root: Field, // new account root to be registered/updated to
    old_account_root: Field, // old account root to be updated from
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 64],
    message: [u8; 32],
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
) -> pub (Field, Field, Field, Field) {
    // TODO: Add EIP712 signature validation
    // Should be a struct usable for both registering and updating
    // Domain hash should be either a public input from contract or a circuit constant added post-deployment of contract
    if is_registering {
        // Register keystore
        let (registry_leaf, nullifier, dummy_nullifier_leaf) = register_keystore(
            chain_id,
            tree_number,
            id,
            eth_address,
            admin,
            new_account_root,
            message,
            pub_key_x,
            pub_key_y,
            signature,
        );
        let role_bytes: [u8; 32] = signer_role.to_be_bytes();
        (role_bytes[0] as Field, registry_leaf, dummy_nullifier_leaf, nullifier)
    } else {
        // Update keystore (can be either main or sub account)
        update_keystore(
            is_admin,
            enforce_permission,
            timestamp, 
            chain_id, 
            tree_number, 
            old_registry_root, 
            old_nullifier_root, 
            account, 
            id,
            eth_address,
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
        )
    }
}