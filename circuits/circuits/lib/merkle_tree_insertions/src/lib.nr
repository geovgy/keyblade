pub fn leaf_insertion<let DEPTH: u32>(
    newLeaf: Field,
    numberOfLeaves: u32,
    lastSubtrees: [[Field; 2]; DEPTH],
    zeroes: [Field; DEPTH],
    hasher: fn([Field; 2]) -> Field
) -> (Field, u32, [[Field; 2]; DEPTH]) {
    let mut index = numberOfLeaves;
    let mut hash = newLeaf;

    // Outputs
    let mut newLastSubtrees = lastSubtrees;

    for i in 0..DEPTH {
        // Determine if this level's index is even or odd
        let mut isEven = (index % 2 == 0);

        // Update lastSubtrees for this level based on the index
        if (isEven) {
            newLastSubtrees[i][0] = hash;
            newLastSubtrees[i][1] = zeroes[i];
        } else {
            newLastSubtrees[i][0] = lastSubtrees[i][0];
            newLastSubtrees[i][1] = hash;
        }

        // Hash the two nodes in lastSubtrees for this level to compute the new hash
        hash = hasher([newLastSubtrees[i][0], newLastSubtrees[i][1]]);

        // Update index for the next level
        index >>= 1;
    }

    (hash, numberOfLeaves + 1, newLastSubtrees)
}

pub fn batch_leaf_insertion<let DEPTH: u32, let BATCH_SIZE: u32>(
    newLeaves: [Field; BATCH_SIZE],
    numberOfLeaves: u32,
    initZero: Field,
    lastSubtrees: [[Field; 2]; DEPTH],
    zeroes: [Field; DEPTH],
    hasher: fn([Field; 2]) -> Field,
    depth_hasher: fn([Field; DEPTH]) -> Field
) -> (Field, u32, Field, Field, Field, [[Field; 2]; DEPTH]) {
    let mut tmpRoot = initZero;
    let mut tmpNumberOfLeaves = numberOfLeaves;
    let mut tmpLastSubtrees = lastSubtrees;

    for i in 0..BATCH_SIZE {
        let mut (
            newRoot,
            newNumberOfLeaves,
            newLastSubtrees
        ) = leaf_insertion(
            newLeaves[i],
            tmpNumberOfLeaves,
            tmpLastSubtrees,
            zeroes,
            hasher
        );
        tmpRoot = newRoot;
        tmpNumberOfLeaves = newNumberOfLeaves;
        tmpLastSubtrees = newLastSubtrees;
    }

    assert(numberOfLeaves + BATCH_SIZE == tmpNumberOfLeaves);

    let mut oldLastSubtreeHashArray = [0; DEPTH];
    let mut newLastSubtreeHashArray = [0; DEPTH];
    for i in 0..DEPTH {
        oldLastSubtreeHashArray[i] = hasher([lastSubtrees[i][0], lastSubtrees[i][1]]);
        newLastSubtreeHashArray[i] = hasher([tmpLastSubtrees[i][0], tmpLastSubtrees[i][1]]);
    }

    let oldSubtreeHash = depth_hasher(oldLastSubtreeHashArray);
    let newSubtreeHash = depth_hasher(newLastSubtreeHashArray);

    let mut zeroHash = initZero;
    for i in 0..DEPTH {
        assert(zeroes[i] == zeroHash);
        zeroHash = hasher([zeroHash, zeroes[i]]);
    }

    (tmpRoot, tmpNumberOfLeaves, zeroHash, oldSubtreeHash, newSubtreeHash, tmpLastSubtrees)
}