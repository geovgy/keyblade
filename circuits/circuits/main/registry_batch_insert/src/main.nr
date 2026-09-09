use merkle::batch_leaf_insertion;
use poseidon::poseidon2::Poseidon2::{hash as poseidon_hash};
use imt::{IndexedMerkleTree, IMTProof};

fn hasher(input: [Field; 2]) -> Field {
    poseidon_hash(input, 2)
}

fn nullifier_hasher(input: [Field; 4]) -> Field {
    poseidon_hash(input, 4)
}

fn depth_hasher(input: [Field; 32]) -> Field {
    poseidon_hash(input, 32)
}

fn main(
    registry_new_leaves: pub [Field; 8],
    registry_leaves_length: pub u32,
    registry_init_zero: pub Field,
    registry_last_subtrees: [[Field; 2]; 32],
    registry_zeroes: [Field; 32],
    nullifier_root_before: pub Field,
    nullifier_root_after: pub Field,
    nullifier_start_index: pub u32,
    nullifier_og_leaves_length: u32,
    nullifier_og_leaves: [IMTProof<64>; 8],
    nullifier_prev_leaves: [IMTProof<64>; 8],
    nullifier_new_leaves: [IMTProof<64>; 8]
) -> pub (Field, u32, Field, Field, Field, [[Field; 2]; 32], [Field; 8], [Field; 8]) {
    let nullifier_tree = IndexedMerkleTree::new(hasher, nullifier_hasher);
    let (
        registry_root_after, 
        new_registry_leaves_length, 
        registry_zero_hash, 
        old_registry_subtree_hash,
        new_registry_subtree_hash, 
        new_registry_last_subtrees
    ) = batch_leaf_insertion(
        registry_new_leaves, 
        registry_leaves_length, 
        registry_init_zero, 
        registry_last_subtrees, 
        registry_zeroes,
        hasher,
        depth_hasher
    );
    nullifier_tree.verify_batch_insertion_proof(
        nullifier_root_before, 
        nullifier_root_after, 
        nullifier_start_index, 
        nullifier_og_leaves_length, 
        nullifier_og_leaves, 
        nullifier_prev_leaves, 
        nullifier_new_leaves
    );
    let mut hashed_nullifier_new_leaves = [0; 8];
    let mut hashed_nullifier_prev_leaves = [0; 8];
    for i in 0..8 {
        hashed_nullifier_new_leaves[i] = nullifier_new_leaves[i].to_leaf_hash(nullifier_hasher);
        hashed_nullifier_prev_leaves[i] = nullifier_prev_leaves[i].to_leaf_hash(nullifier_hasher);
    }
    (registry_root_after, new_registry_leaves_length, registry_zero_hash, old_registry_subtree_hash, new_registry_subtree_hash, new_registry_last_subtrees, hashed_nullifier_new_leaves, hashed_nullifier_prev_leaves)
}