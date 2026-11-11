use merkle::batch_leaf_insertion;
use shared::{constants::REGISTRY_TREE_DEPTH, hash};

fn hasher(input: [Field; 2]) -> Field {
    hash(input)
}

fn depth_hasher(input: [Field; REGISTRY_TREE_DEPTH]) -> Field {
    hash(input)
}

fn main(
    leaves: pub [Field; 8],
    numberOfLeaves: pub u32,
    initZero: pub Field,
    lastSubtrees: [[Field; 2]; REGISTRY_TREE_DEPTH],
    zeroes: [Field; REGISTRY_TREE_DEPTH],
) -> pub (Field, u32, Field, Field, Field, [[Field; 2]; REGISTRY_TREE_DEPTH]) {
    batch_leaf_insertion(
        leaves,
        numberOfLeaves,
        initZero,
        lastSubtrees,
        zeroes,
        hasher,
        depth_hasher,
    )
}
