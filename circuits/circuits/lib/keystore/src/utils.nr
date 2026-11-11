use indexed_merkle_tree::IMTProof;
use shared::{hash, types::{EthereumAddress, NullifyingSecret}};

pub fn get_nonce_nullifier(
    nullifying_secret: NullifyingSecret,
    eth_address: EthereumAddress,
    nonce: Field,
) -> Field {
    hash([nullifying_secret, eth_address, nonce])
}

pub fn get_update_nullifier(
    nullifying_secret: NullifyingSecret,
    previous_leaf_index: Field,
    tree_epoch: Field,
) -> Field {
    hash([nullifying_secret, previous_leaf_index, tree_epoch, 0x1])
}

// A pseudo update nullifier to make registers and updates indistinguishable to observers
pub fn get_registration_update_nullifier(
    nullifying_secret: NullifyingSecret,
    eth_address: EthereumAddress,
    nonce: Field,
    tree_epoch: Field,
) -> Field {
    hash(
        [nullifying_secret, hash([eth_address, nonce]), tree_epoch, 0x0],
    )
}

pub fn verify_previous_nonce<let N: u32>(
    nullifier_root: Field,
    nullifying_secret: NullifyingSecret,
    eth_address: EthereumAddress,
    nonce: Field,
    previous_nonce_proof: IMTProof<N>,
) {
    if nonce != 0 {
        let previous_nullifier = get_nonce_nullifier(nullifying_secret, eth_address, nonce - 1);
        assert(previous_nonce_proof.root == nullifier_root, "previous nonce root mismatch");
        assert(previous_nonce_proof.leafKey == previous_nullifier, "previous nonce key mismatch");
        assert(
            previous_nonce_proof.leafValue == previous_nullifier,
            "previous nonce value mismatch",
        );
        previous_nonce_proof.verify(hash, hash);
    }
}
