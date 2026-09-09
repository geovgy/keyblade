use merkle::hash;

pub fn get_account_nullifier(id: Field, address: Field, pubkey_x: Field, pubkey_y: Field) -> Field {
    hash([id, address, pubkey_x, pubkey_y])
}

pub fn get_account(chain_id: Field, id: Field, eth_address: Field, admin: Field) -> Field {
    let account_id = get_account_id(id, admin);
    let account = hash([eth_address, account_id]);
    hash([chain_id, account])
}

pub fn get_account_id(id: Field, admin: Field) -> Field {
    hash([id, admin])
}