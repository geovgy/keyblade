use merkle::batch_leaf_insertion;
use poseidon::poseidon2::Poseidon2::{hash as poseidon_hash};

fn hasher(input: [Field; 2]) -> Field {
    poseidon_hash(input, 2)
}

fn depth_hasher(input: [Field; 20]) -> Field {
    poseidon_hash(input, 20)
}

fn main(
    leaves: pub [Field; 8],
    numberOfLeaves: pub u32,
    initZero: pub Field,
    lastSubtrees: [[Field; 2]; 20],
    zeroes: [Field; 20]
) -> pub (Field, u32, Field, Field, Field, [[Field; 2]; 20]) {
    batch_leaf_insertion(
        leaves, 
        numberOfLeaves, 
        initZero, 
        lastSubtrees, 
        zeroes,
        hasher,
        depth_hasher
    )
}