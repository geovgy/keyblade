use imt::{IMTProof, IndexedMerkleTree};
use merkle::batch_leaf_insertion;
use shared::{constants::{NULLIFIER_TREE_DEPTH, REGISTRY_TREE_DEPTH}, hash};

global REGISTRY_BATCH_SIZE: u32 = 8;
global NULLIFIER_BATCH_SIZE: u32 = 2 * REGISTRY_BATCH_SIZE;

fn hasher(input: [Field; 2]) -> Field {
    hash(input)
}

fn nullifier_hasher(input: [Field; 4]) -> Field {
    hash(input)
}

fn depth_hasher(input: [Field; REGISTRY_TREE_DEPTH]) -> Field {
    hash(input)
}

fn main(
    registry_new_leaves: pub [Field; REGISTRY_BATCH_SIZE],
    nonce_nullifiers: pub [Field; REGISTRY_BATCH_SIZE],
    update_nullifier_keys: pub [Field; REGISTRY_BATCH_SIZE],
    registry_leaves_length: pub u32,
    registry_init_zero: pub Field,
    registry_last_subtrees: [[Field; 2]; REGISTRY_TREE_DEPTH],
    registry_zeroes: [Field; REGISTRY_TREE_DEPTH],
    nullifier_root_before: pub Field,
    nullifier_root_after: pub Field,
    nullifier_start_index: pub u32,
    nullifier_og_leaves_length: u32,
    nullifier_og_leaves: [IMTProof<NULLIFIER_TREE_DEPTH>; NULLIFIER_BATCH_SIZE],
    nullifier_prev_leaves: [IMTProof<NULLIFIER_TREE_DEPTH>; NULLIFIER_BATCH_SIZE],
    nullifier_new_leaves: [IMTProof<NULLIFIER_TREE_DEPTH>; NULLIFIER_BATCH_SIZE],
    ) -> pub (Field, u32, Field, Field, Field, [[Field; 2]; REGISTRY_TREE_DEPTH], [Field; NULLIFIER_BATCH_SIZE], [Field; NULLIFIER_BATCH_SIZE]) {
    // The caller derives update_nullifier_keys as hash([tree_epoch, update_nullifier])
    // from RegistryChange. Insert each nonce nullifier before its epoch-scoped
    // update key; nullifier-tree keys and values are identical.
    for i in 0..REGISTRY_BATCH_SIZE {
        assert(
            nullifier_new_leaves[2 * i].leafKey == nonce_nullifiers[i],
            "nonce nullifier key mismatch",
        );
        assert(
            nullifier_new_leaves[2 * i].leafValue == nonce_nullifiers[i],
            "nonce nullifier value mismatch",
        );
        assert(
            nullifier_new_leaves[2 * i + 1].leafKey == update_nullifier_keys[i],
            "update nullifier leaf key mismatch",
        );
        assert(
            nullifier_new_leaves[2 * i + 1].leafValue == update_nullifier_keys[i],
            "update nullifier leaf value mismatch",
        );
    }
    let nullifier_tree = IndexedMerkleTree::new(hasher, nullifier_hasher);
    let (registry_root_after, new_registry_leaves_length, registry_zero_hash, old_registry_subtree_hash, new_registry_subtree_hash, new_registry_last_subtrees) = batch_leaf_insertion(
        registry_new_leaves,
        registry_leaves_length,
        registry_init_zero,
        registry_last_subtrees,
        registry_zeroes,
        hasher,
        depth_hasher,
    );
    nullifier_tree.verify_batch_insertion_proof(
        nullifier_root_before,
        nullifier_root_after,
        nullifier_start_index,
        nullifier_og_leaves_length,
        nullifier_og_leaves,
        nullifier_prev_leaves,
        nullifier_new_leaves,
    );
    let mut hashed_nullifier_new_leaves = [0; NULLIFIER_BATCH_SIZE];
    let mut hashed_nullifier_prev_leaves = [0; NULLIFIER_BATCH_SIZE];
    for i in 0..NULLIFIER_BATCH_SIZE {
        hashed_nullifier_new_leaves[i] = nullifier_new_leaves[i].to_leaf_hash(nullifier_hasher);
        hashed_nullifier_prev_leaves[i] = nullifier_prev_leaves[i].to_leaf_hash(nullifier_hasher);
    }
    (
        registry_root_after, new_registry_leaves_length, registry_zero_hash,
        old_registry_subtree_hash, new_registry_subtree_hash, new_registry_last_subtrees,
        hashed_nullifier_new_leaves, hashed_nullifier_prev_leaves,
    )
}
