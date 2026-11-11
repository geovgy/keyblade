pub mod constants;
pub mod merkle;
pub mod proofs;
pub mod types;

use poseidon::poseidon2::Poseidon2;
use types::{AccountAddress, EthereumAddress, NullifyingPublicKey};

pub fn hash<let N: u32>(inputs: [Field; N]) -> Field {
    Poseidon2::hash(inputs, N)
}

pub fn get_account_address(
    eth_address: EthereumAddress,
    nullifying_public_key: NullifyingPublicKey,
) -> AccountAddress {
    hash([eth_address, nullifying_public_key])
}

// Epoch-scoped key for a real or pseudo update nullifier in the nullifier tree.
pub fn get_nullifier_leaf_key(tree_epoch: Field, update_nullifier: Field) -> Field {
    hash([tree_epoch, update_nullifier])
}

// Split 256-bit hash into two 128-bit halves for public output
// Each half fits safely within the BN254 scalar field
pub fn split_hashed_message(hashed_message: [u8; 32]) -> (Field, Field) {
    let mut hashed_message_hi: [u8; 16] = [0; 16];
    let mut hashed_message_lo: [u8; 16] = [0; 16];
    for i in 0..16 {
        hashed_message_hi[i] = hashed_message[i];
        hashed_message_lo[i] = hashed_message[i + 16];
    }
    (Field::from_be_bytes(hashed_message_hi), Field::from_be_bytes(hashed_message_lo))
}
