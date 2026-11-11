use crate::hash;

// M is the max depth of the merkle tree
pub fn calculate_root<let M: u32>(
    hasher: fn([Field; 2]) -> Field,
    leaf: Field,
    index: Field,
    paths: [Field; M],
    max_depth: u32,
) -> Field {
    assert(max_depth <= M, "Max depth is greater than the merkle tree depth");
    let mut hashed = leaf;

    let mut idx = index as u32;
    assert(index == idx as Field, "Merkle leaf index exceeds u32");
    for i in 0..max_depth {
        if paths[i] != 0 {
            let is_right = ((idx & 1) == 0) as bool;
            let (hash_left, hash_right) = if is_right {
                (hashed, paths[i])
            } else {
                (paths[i], hashed)
            };
            hashed = hasher([hash_left, hash_right]);
            idx >>= 1;
        }
    }

    assert(idx == 0, "Merkle leaf index exceeds path depth");
    hashed
}

pub fn assert_merkle_leaf_membership<let M: u32>(
    root: Field,
    leaf: Field,
    index: Field,
    paths: [Field; M],
) {
    assert(
        calculate_root(hash, leaf, index, paths, M) == root,
        "Merkle leaf membership check failed",
    );
}

pub fn assert_merkle_leaf_membership_with_hasher<let M: u32>(
    hasher: fn([Field; 2]) -> Field,
    root: Field,
    leaf: Field,
    index: Field,
    paths: [Field; M],
    max_depth: u32,
) {
    assert(
        calculate_root(hasher, leaf, index, paths, max_depth) == root,
        "Merkle leaf membership check failed",
    );
}
