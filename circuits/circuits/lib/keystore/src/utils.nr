use merkle::hash;
use keccak256::keccak256;

pub struct StealthAccount {
    pub id: Field,
    pub origin_address: Field
}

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

pub fn compute_stealth_address(id: [u8; 32], eth_address: [u8; 20]) -> Field {
    let hashed_addr = keccak256(id.concat(eth_address), 52);
    let mut stealth_addr= [0; 20];
    for i in 0..20 {
        stealth_addr[i] = hashed_addr[i + 12];
    }
    Field::from_be_bytes(stealth_addr)
}