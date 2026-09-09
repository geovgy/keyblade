use poseidon::poseidon2::Poseidon2;
use keystore::Keystore;
use signer::Signer;
use signer::eddsa_poseidon_signer::EddsaPoseidonSigner;

struct SignerPermission {
    address: Field, // Restrict signer to only update keystore of this address (0 = any)
    chain_id: Field, // 0 = all
    start_time: u32, // 0 = now
    expiry_time: u32, // 0 = infinite
    keystore_root: Field // Restrict signer to only update to this keystore root (0 = any)
}

fn hasher<let N: u32>(inputs: [Field; N]) -> Field {
    Poseidon2::hash(inputs, N)
}

fn get_account_nullifier(chain_id: Field, address: Field, pubkey_x: Field, pubkey_y: Field) -> Field {
    hasher([chain_id, address, pubkey_x, pubkey_y])
}

fn register_keystore(
    chain_id: Field, // pub
    tree_number: Field,
    pub_key_x: Field,
    pub_key_y: Field,
    account_root: Field,
    signature: [u8; 96],
) -> (Field, Field, Field) { // Outputs the registry leaf and the nullifier hash
    let account = EddsaPoseidonSigner::from(pub_key_x, pub_key_y);
    let mut address = account.get_address();
    address = hasher([chain_id, address]);
    let message = hasher([chain_id, address, account_root]);
    let verified = account.verify_signature(signature, message);
    assert(verified, "Invalid signature");
    let registry_leaf = hasher([address, account_root]);
    let nullifier = get_account_nullifier(chain_id, address, pub_key_x, pub_key_y);
    let dummy_nullifier_leaf = hasher([tree_number, address, nullifier]);
    (registry_leaf, nullifier, dummy_nullifier_leaf)
}

fn register_sub_keystore(
    enforce_permission: bool,
    timestamp: u32,
    chain_id: Field, // pub
    tree_number: Field,
    registry_root: Field, // pub
    nullifier_root: Field, // pub
    account_address: Field,
    sub_account_id: Field, // The same as blinding factor
    sub_account_root: Field,
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 96],
    signer_scheme: u8,
    signer_role: Field,
    signer_permission: SignerPermission,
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
) -> (Field, Field, Field, Field) {
    let sub_address = hasher([account_address, sub_account_id]);
    let message = hasher([chain_id, sub_address, account_root]);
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
        message, 
        account_index, 
        account_siblings, 
        registry_index, 
        registry_siblings,
        nullifier_low_idx,
        nullifier_low_value,
        nullifier_next_idx,
        nullifier_next_value,
        nullifier_siblings,
    );

    let sub_keystore = Keystore::new(
        sub_address,
        sub_account_root,
        registry_root,
        nullifier_root,
        hasher,
        hasher
    );

    // Verify signer permission
    let role_bytes: [u8; 32] = signer_role.to_be_bytes();
    if (enforce_permission) {
        let hashedPermission = hasher([signer_permission.chain_id, signer_permission.start_time as Field, signer_permission.expiry_time as Field, signer_permission.keystore_root]);
        let hashedPermission_bytes: [u8; 32] = hashedPermission.to_be_bytes();
        for i in 0..20 {
            assert(role_bytes[i + 12] == hashedPermission_bytes[i], "Invalid signer permission");
        }
        if (signer_permission.address != 0) {
            assert(signer_permission.address == sub_address, "Signer permission address and stealth address do not match");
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
            assert(signer_permission.keystore_root == sub_account_root, "Signer permission keystore root and new account root do not match");
        }
    }

    // Returns the nullifier hash to be added to the nullifier tree
    let registry_leaf = sub_keystore.get_registry_leaf();
    let account_nullifier = hasher([chain_id, account_address, sub_account_id]);
    let dummy_nullifier_leaf = hasher([tree_number, sub_address, account_nullifier]);
    (role_bytes[0] as Field, registry_leaf, account_nullifier, dummy_nullifier_leaf)
}

fn update_sub_keystore(
    enforce_permission: bool,
    timestamp: u32,
    chain_id: Field, // pub
    tree_number: Field,
    registry_root: Field, // pub
    nullifier_root: Field, // pub
    account_address: Field,
    sub_account_id: Field, // The same as blinding factor
    new_sub_account_root: Field,
    old_sub_account_root: Field,
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 96],
    signer_scheme: u8,
    signer_role: Field,
    signer_permission: SignerPermission,
    account_root: Field,
    account_index: Field,
    account_siblings: [Field; 20],
    registry_index: Field,
    registry_siblings: [Field; 32],
    nullifier_low_idx: u32,
    nullifier_low_value: Field,
    nullifier_next_idx: u32,
    nullifier_next_value: Field,
    nullifier_siblings: [Field; 64],
    sub_registry_index: Field,
    sub_registry_siblings: [Field; 32],
    sub_nullifier_low_idx: u32,
    sub_nullifier_low_value: Field,
    sub_nullifier_next_idx: u32,
    sub_nullifier_next_value: Field,
    sub_nullifier_siblings: [Field; 64]
) -> (Field, Field, Field, Field) {
    let sub_address = hasher([account_address, sub_account_id]);
    let message = hasher([chain_id, sub_address, account_root]);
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
        message, 
        account_index, 
        account_siblings, 
        registry_index, 
        registry_siblings,
        nullifier_low_idx,
        nullifier_low_value,
        nullifier_next_idx,
        nullifier_next_value,
        nullifier_siblings,
    );

    let old_sub_keystore = Keystore::new(
        sub_address,
        old_sub_account_root,
        registry_root,
        nullifier_root,
        hasher,
        hasher
    );
    old_sub_keystore.verify_account_in_registry(sub_registry_index, sub_registry_siblings);
    old_sub_keystore.verify_exclusion_from_nullifier_tree(sub_registry_index, sub_nullifier_low_idx, sub_nullifier_low_value, sub_nullifier_next_idx, sub_nullifier_next_value, sub_nullifier_siblings);

    let new_sub_keystore = Keystore::new(
        sub_address,
        new_sub_account_root,
        registry_root,
        nullifier_root,
        hasher,
        hasher
    );

    // Verify signer permission
    let role_bytes: [u8; 32] = signer_role.to_be_bytes();
    if (enforce_permission) {
        let hashedPermission = hasher([signer_permission.chain_id, signer_permission.start_time as Field, signer_permission.expiry_time as Field, signer_permission.keystore_root]);
        let hashedPermission_bytes: [u8; 32] = hashedPermission.to_be_bytes();
        for i in 0..20 {
            assert(role_bytes[i + 12] == hashedPermission_bytes[i], "Invalid signer permission");
        }
        if (signer_permission.address != 0) {
            assert(signer_permission.address == sub_address, "Signer permission address and stealth address do not match");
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
            assert(signer_permission.keystore_root == new_sub_account_root, "Signer permission keystore root and new account root do not match");
        }
    }

    // Returns the nullifier hash to be added to the nullifier tree
    let nullifier_leaf = old_sub_keystore.get_nullifier(sub_registry_index);
    let registry_leaf = new_sub_keystore.get_registry_leaf();
    let dummy_register_nullifier = hasher([tree_number, sub_address, nullifier_leaf]);
    (role_bytes[0] as Field, registry_leaf, dummy_register_nullifier, nullifier_leaf)
}

fn update_keystore(
    enforce_permission: bool,
    timestamp: u32,
    chain_id: Field, // pub
    tree_number: Field,
    registry_root: Field, // pub
    nullifier_root: Field, // pub
    account_address: Field,
    new_account_root: Field,
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 96],
    signer_scheme: u8,
    signer_role: Field,
    signer_permission: SignerPermission,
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
) -> (Field, Field, Field, Field) {
    let message = hasher([chain_id, account_address, new_account_root, account_root]);
    // Verify signer and account in registry
    let signer = Signer::new(
        pub_key_x, 
        pub_key_y, 
        signer_scheme, 
        signer_role
    );
    let old_keystore = Keystore::new(
        account_address,
        account_root,
        registry_root,
        nullifier_root,
        hasher,
        hasher
    );
    old_keystore.verify_signature(
        signer, 
        signature, 
        message, 
        account_index, 
        account_siblings, 
        registry_index, 
        registry_siblings,
        nullifier_low_idx,
        nullifier_low_value,
        nullifier_next_idx,
        nullifier_next_value,
        nullifier_siblings,
    );

    let new_keystore = Keystore::new(
        account_address,
        new_account_root,
        registry_root,
        nullifier_root,
        hasher,
        hasher
    );

    // Verify signer permission
    let role_bytes: [u8; 32] = signer_role.to_be_bytes();
    if (enforce_permission) {
        let hashedPermission = hasher([signer_permission.chain_id, signer_permission.start_time as Field, signer_permission.expiry_time as Field, signer_permission.keystore_root]);
        let hashedPermission_bytes: [u8; 32] = hashedPermission.to_be_bytes();
        for i in 0..20 {
            assert(role_bytes[i + 12] == hashedPermission_bytes[i], "Invalid signer permission");
        }
        if (signer_permission.address != 0) {
            assert(signer_permission.address == account_address, "Signer permission address and account address do not match");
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
    let nullifier_leaf = old_keystore.get_nullifier(registry_index);
    let registry_leaf = new_keystore.get_registry_leaf();
    let dummy_register_nullifier = hasher([tree_number, account_address, nullifier_leaf]);
    (role_bytes[0] as Field, registry_leaf, dummy_register_nullifier, nullifier_leaf)
}

fn main(
    is_registering: bool,
    enforce_permission: pub bool,
    timestamp: pub u32, // pub
    chain_id: pub Field, // pub
    tree_number: pub Field,
    registry_root: pub Field, // pub
    nullifier_root: pub Field, // pub
    account_address: Field,
    sub_account_id: Field, // The same as blinding factor
    new_account_root: Field,
    old_sub_account_root: Field,
    pub_key_x: [u8; 32],
    pub_key_y: [u8; 32],
    signature: [u8; 96],
    signer_scheme: u8,
    signer_role: Field,
    signer_permission: SignerPermission,
    account_root: Field,
    account_index: Field,
    account_siblings: [Field; 20],
    registry_index: Field,
    registry_siblings: [Field; 32],
    nullifier_low_idx: u32,
    nullifier_low_value: Field,
    nullifier_next_idx: u32,
    nullifier_next_value: Field,
    nullifier_siblings: [Field; 64],
    sub_registry_index: Field,
    sub_registry_siblings: [Field; 32],
    sub_nullifier_low_idx: u32,
    sub_nullifier_low_value: Field,
    sub_nullifier_next_idx: u32,
    sub_nullifier_next_value: Field,
    sub_nullifier_siblings: [Field; 64]
) -> pub (Field, Field, Field, Field) {
    let is_sub = sub_account_id != 0;
    if is_registering & !is_sub {
        // Register keystore
        let (registry_leaf, nullifier, dummy_nullifier_leaf) = register_keystore(
            chain_id,
            tree_number,
            std::field::bytes32_to_field(pub_key_x),
            std::field::bytes32_to_field(pub_key_y),
            new_account_root,
            signature,
        );
        let role_bytes: [u8; 32] = signer_role.to_be_bytes();
        (role_bytes[0] as Field, registry_leaf, dummy_nullifier_leaf, nullifier)
    } else if is_registering & is_sub {
        // Register stealth keystore under main account
        register_sub_keystore(
            enforce_permission,
            timestamp,
            chain_id,
            tree_number,
            registry_root,
            nullifier_root,
            account_address,
            sub_account_id,
            new_account_root,
            pub_key_x,
            pub_key_y,
            signature,
            signer_scheme,
            signer_role,
            signer_permission,
            account_root,
            account_index,
            account_siblings,
            registry_index,
            registry_siblings,
            nullifier_low_idx,
            nullifier_low_value,
            nullifier_next_idx,
            nullifier_next_value,
            nullifier_siblings
        )
    } else if !is_registering & !is_sub {
        // Update keystore (can be either main or sub account)
        update_keystore(
            enforce_permission,
            timestamp, 
            chain_id, 
            tree_number, 
            registry_root, 
            nullifier_root, 
            account_address, 
            new_account_root, 
            pub_key_x, 
            pub_key_y, 
            signature, 
            signer_scheme, 
            signer_role,
            signer_permission,
            account_root,
            account_index,
            account_siblings,
            registry_index,
            registry_siblings,
            nullifier_low_idx,
            nullifier_low_value,
            nullifier_next_idx,
            nullifier_next_value,
            nullifier_siblings
        )
    } else {
        // Update keystore of stealth account by main account
        update_sub_keystore(
            enforce_permission,
            timestamp,
            chain_id,
            tree_number,
            registry_root,
            nullifier_root,
            account_address,
            sub_account_id,
            new_account_root,
            old_sub_account_root,
            pub_key_x,
            pub_key_y,
            signature,
            signer_scheme,
            signer_role,
            signer_permission,
            account_root,
            account_index,
            account_siblings,
            registry_index,
            registry_siblings,
            nullifier_low_idx,
            nullifier_low_value,
            nullifier_next_idx,
            nullifier_next_value,
            nullifier_siblings,
            sub_registry_index,
            sub_registry_siblings,
            sub_nullifier_low_idx,
            sub_nullifier_low_value,
            sub_nullifier_next_idx,
            sub_nullifier_next_value,
            sub_nullifier_siblings
        )
    }
}