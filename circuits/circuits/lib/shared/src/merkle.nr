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

// Lean trees promote nodes without hashing when a right sibling is missing.
// The raw root does not authenticate size. Callers relying on a physical index
// for revocation must authenticate size separately to prevent path aliases.
pub fn assert_lean_merkle_leaf_membership<let M: u32>(
    root: Field,
    leaf: Field,
    index: Field,
    size: Field,
    paths: [Field; M],
) {
    let mut width = size as u64;
    assert(size == width as Field, "Invalid registry size");
    assert((width > 0) & (width <= (1 as u64 << M as u64)), "Invalid registry size");
    let mut idx = index as u64;
    assert((index == idx as Field) & (idx < width), "Registry index out of range");
    let mut node = leaf;
    for level in 0..M {
        let sibling_exists = (idx ^ 1) < width;
        if sibling_exists {
            assert(paths[level] != 0, "Missing registry sibling");
            node = if (idx & 1) == 0 {
                hash([node, paths[level]])
            } else {
                hash([paths[level], node])
            };
        } else {
            assert(paths[level] == 0, "Unexpected registry sibling");
        }
        idx >>= 1;
        width = (width + 1) / 2;
    }
    assert((idx == 0) & (width == 1), "Registry path exceeds depth");
    assert(node == root, "Merkle leaf membership check failed");
}

#[test]
fn lean_tree_promoted_leaf_uses_physical_index() {
    let left = hash([11, 22]);
    let root = hash([left, 33]);
    assert_lean_merkle_leaf_membership(root, 33, 2, 3, [0, left, 0]);
}

#[test(should_fail)]
fn lean_tree_cannot_claim_compressed_index() {
    let left = hash([11, 22]);
    let root = hash([left, 33]);
    assert_lean_merkle_leaf_membership(root, 33, 1, 3, [left, 0, 0]);
}
