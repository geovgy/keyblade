// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {IAccountRegistry} from "./interfaces/IAccountRegistry.sol";
import {ICrossL2ProverV2} from "../utils/interfaces/ICrossL2ProverV2.sol";
import {RegistryHonkVerifierLib} from "../verifiers/libraries/RegistryHonkVerifierLib.sol";
import {RegistryWithRoleHonkVerifierLib} from "../verifiers/libraries/RegistryWithRoleHonkVerifierLib.sol";
import {RegistryWithAddressRoleHonkVerifierLib} from "../verifiers/libraries/RegistryWithAddressRoleHonkVerifierLib.sol";
import {Keystore, RegistrySignals, AccountEntry, BatchInsertionEntry, ACL_REGISTRY_ADMIN_ROLE, ACL_REGISTRY_PERMIT_ROLE} from "./types/AccountRegistryTypes.sol";
import {BinaryIMTData, BinaryIMTLib} from "../utils/libraries/imt/BinaryIMTLib.sol";
import {Poseidon2HashLib} from "../utils/libraries/Poseidon2HashLib.sol";
import {SNARK_SCALAR_FIELD, PROOF_TIMESTAMP_MARGIN} from "../utils/Constants.sol";
import {IndexedMerkleTreeLib, IndexedMerkleTree, Node} from "../utils/libraries/IndexedMerkleTree.sol";
import {IVerifier} from "../verifiers/interfaces/IVerifier.sol";


contract AccountRegistry {
    using BinaryIMTLib for BinaryIMTData;
    using Poseidon2HashLib for address;
    using IndexedMerkleTreeLib for IndexedMerkleTree;

    address public immutable poseidon2;

    IVerifier public immutable verifier;

    // Only used if the contract is on a different chain
    ICrossL2ProverV2 public immutable crossL2Prover;

    uint8 internal constant MERKLE_DEPTH = 32;
    uint256 public constant ROOT_VALIDITY_DURATION = 300000; // 5 minutes
    uint256 public constant BATCH_ONLY_DURATION = 3; // 3 seconds
    
    uint256 internal _currentTreeNumber;
    uint256 internal _currentBatchStartIndex;

    uint256 public batchOnlyDeadline;

    uint256 public minimumBatchSize;

    uint256 internal _pendingIndex;

    mapping(uint256 index => AccountEntry) internal _pendingEntries;

    mapping(uint256 size => IVerifier) internal _batchInsertionVerifiers;

    mapping(uint256 treeNumber => BinaryIMTData) internal _trees;
    mapping(uint256 treeNumber => IndexedMerkleTree) internal _nullifierTrees;

    // Tree number => Merkle root => block number when replaced
    mapping(uint256 treeNumber => mapping(uint256 root => uint256 timestamp)) internal _pastRegistryRoots;
    mapping(uint256 treeNumber => mapping(uint256 root => uint256 timestamp)) internal _pastNullifierRoots;

    mapping(uint256 nullifierHash => bool used) internal _nullifierHashes;

    event AccountSet(
        uint256 indexed treeNumber, 
        uint256 indexed registryLeaf, 
        uint256 nullifier, 
        uint256 nullifierHash
    );
    event AccountPending(
        uint256 indexed pendingIndex,
        uint256 indexed treeNumber,
        uint256 indexed registryLeaf,
        uint256 nullifier,
        uint256 nullifierHash
    );
    event BatchInsertion(
        uint256 indexed treeNumber, 
        uint256 indexed startIndex, 
        uint256[] leaves, 
        uint256[] subtrees
    );
    event RootsUpdated(
        uint256 indexed treeNumber, 
        uint256 indexed registryRoot, 
        uint256 indexed nullifierRoot, 
        uint256 chainId, 
        uint256 timestamp
    );

    error NotSourceChain();
    error CannotBeSourceChain();
    error CannotBeNullAddress();
    error CannotBeZeroValue();
    error MerkleRootCannotBeZero();
    error InvalidRegistryTreeNumber();

    constructor(
        address poseidon2_,
        ICrossL2ProverV2 crossL2Prover_,
        IVerifier verifier_,
        uint256[] memory batchSizes_,
        IVerifier[] memory batchInsertionVerifiers_
    ) {
        if (address(poseidon2_) == address(0)) revert CannotBeNullAddress();
        if (address(crossL2Prover_) == address(0)) revert CannotBeNullAddress();
        poseidon2 = poseidon2_;
        crossL2Prover = crossL2Prover_;
        verifier = verifier_;
        for (uint256 i; i < batchSizes_.length; i++) {
            require(batchSizes_[i] > 0, "Batch size must be greater than 0");
            if (address(batchInsertionVerifiers_[i]) == address(0)) revert CannotBeNullAddress();
            _batchInsertionVerifiers[batchSizes_[i]] = batchInsertionVerifiers_[i];
            if (i == 0 || batchSizes_[i] < minimumBatchSize) {
                minimumBatchSize = batchSizes_[i];
            }
        }
        _init(_currentTreeNumber);
    }

    function broadcastRoots(uint256 treeNumber) external {
        emit RootsUpdated(treeNumber, _trees[treeNumber].root, _nullifierTrees[treeNumber].root, block.chainid, block.timestamp);
    }

    function setAccount(AccountEntry calldata entry, bytes calldata proof /*, bool addToBatch */) external {
        // if (addToBatch) {
            _verifyAccountEntry(entry, proof);
            _pendingEntries[_pendingIndex] = entry;
            _nullifierHashes[entry.nullifierHash] = true;
            emit AccountPending(_pendingIndex, entry.treeNumber, entry.registryLeaf, entry.nullifier, entry.nullifierHash);
            unchecked { ++_pendingIndex; }
        // } else {
        //     require(block.timestamp > batchOnlyDeadline, "Batch only mode is active");
        //     _verifyAccountEntry(entry, proof);
        //     _nullifierHashes[entry.nullifierHash] = true;
        //     (uint256 treeNumber, uint256 newRegistryRoot, uint256 newNullifierRoot) = _insert(entry.registryLeaf, entry.nullifier);
        //     emit RootsUpdated(treeNumber, newRegistryRoot, newNullifierRoot, block.chainid, block.timestamp);
        //     emit AccountSet(treeNumber, entry.registryLeaf, entry.nullifier, entry.nullifierHash);
        //     batchOnlyDeadline = block.timestamp + BATCH_ONLY_DURATION;
        // }
    }

    function setAccountNow(AccountEntry calldata entry, bytes calldata proof, uint256 lowNullifierIndex) external {
        require(block.timestamp > batchOnlyDeadline, "Batch only mode is active");
        _verifyAccountEntry(entry, proof);
        _nullifierHashes[entry.nullifierHash] = true;
        (uint256 treeNumber, uint256 newRegistryRoot, uint256 newNullifierRoot) = _insert(entry.registryLeaf, entry.nullifier, lowNullifierIndex);
        emit RootsUpdated(treeNumber, newRegistryRoot, newNullifierRoot, block.chainid, block.timestamp);
        emit AccountSet(treeNumber, entry.registryLeaf, entry.nullifier, entry.nullifierHash);

        // Add a buffer period for only batch insertions if the minimum batch size is reached
        uint256 pendingBatchSize = _pendingIndex - _currentBatchStartIndex;
        if (pendingBatchSize >= minimumBatchSize) {
            batchOnlyDeadline = block.timestamp + BATCH_ONLY_DURATION;
        }
    }

    function setAccountBatch(
        BatchInsertionEntry calldata batch,
        bytes calldata proof
    ) external {
        require(batch.size > 0, "Batch size must be greater than 0");
        require(batch.size <= _pendingIndex - _currentBatchStartIndex, "Batch size exceeds pending entries");
        IVerifier batchVerifier = _batchInsertionVerifiers[batch.size];
        require(address(batchVerifier) != address(0), "Batch insertion verifier not set");

        uint256[] memory newRegistryLeaves = new uint256[](batch.size);
        for (uint256 i = 0; i < batch.size; i++) {
            newRegistryLeaves[i] = _pendingEntries[_currentBatchStartIndex + i].registryLeaf;
        }

        uint256 prevNumberOfLeaves = _trees[_currentTreeNumber].numberOfLeaves;
        uint256 oldSubtreeHash = _trees[_currentTreeNumber].lastSubtreeHash;
        uint256 nullifierRootBefore = _nullifierTrees[_currentTreeNumber].root;

        // Insert into trees
        (
            uint256 newNullifierRoot, 
            uint256[] memory prevNullifierLeaves, 
            uint256[] memory newNullifierLeaves
        ) = _insertBatch(
            batch,
            newRegistryLeaves
        );

        // Verify proof of both registry and nullifier tree batch insertion correctness
        bytes32[] memory inputs = _toBatchInsertionProofInputs(
            batch,
            prevNumberOfLeaves,
            newRegistryLeaves,
            oldSubtreeHash,
            nullifierRootBefore,
            newNullifierRoot,
            prevNullifierLeaves,
            newNullifierLeaves
        );
        require(batchVerifier.verify(proof, inputs), "Invalid proof");

        for (uint256 i = 0; i < batch.size; i++) {
            emit AccountSet(_currentTreeNumber, _pendingEntries[_currentBatchStartIndex + i].registryLeaf, _pendingEntries[_currentBatchStartIndex + i].nullifier, _pendingEntries[_currentBatchStartIndex + i].nullifierHash);
        }

        emit BatchInsertion(_currentTreeNumber, _currentBatchStartIndex, newRegistryLeaves, batch.newRegistrySubtrees);
        unchecked {
            _currentBatchStartIndex += batch.size;
        }

        emit RootsUpdated(_currentTreeNumber, _trees[_currentTreeNumber].root, _nullifierTrees[_currentTreeNumber].root, block.chainid, block.timestamp);

        // Add a buffer period for only batch insertions if the minimum batch size is reached
        uint256 pendingBatchSize = _pendingIndex - _currentBatchStartIndex;
        if (pendingBatchSize >= minimumBatchSize) {
            batchOnlyDeadline = block.timestamp + BATCH_ONLY_DURATION;
        }
    }

    function _verifyAccountEntry(AccountEntry calldata entry, bytes calldata proof) internal view {
        bool valid = validRoots(entry.treeNumber, entry.registryRoot, entry.nullifierRoot);
        require(valid, "Invalid registry and/or nullifier root");
        require(!_nullifierHashes[entry.nullifierHash], "Nullifier hash already used");

        // Check timestamp used in proof is within margin of error of current block timestamp
        require(entry.timestamp >= block.timestamp - PROOF_TIMESTAMP_MARGIN, "Timestamp is too old");
        require(entry.timestamp <= block.timestamp + PROOF_TIMESTAMP_MARGIN, "Timestamp is too new");

        // Check role is valid
        bytes32 role = bytes32(uint256(entry.role));
        require(role == ACL_REGISTRY_ADMIN_ROLE || role == ACL_REGISTRY_PERMIT_ROLE, "Invalid role");
        
        // Verify proof
        bytes32[] memory inputs = new bytes32[](10);
        inputs[0] = bytes32(uint256(role == ACL_REGISTRY_PERMIT_ROLE ? 1 : 0));
        inputs[1] = bytes32(entry.timestamp);
        inputs[2] = bytes32(block.chainid);
        inputs[3] = bytes32(entry.treeNumber);
        inputs[4] = bytes32(entry.registryRoot);
        inputs[5] = bytes32(entry.nullifierRoot);
        inputs[6] = role;
        inputs[7] = bytes32(entry.registryLeaf);
        inputs[8] = bytes32(entry.nullifier);
        inputs[9] = bytes32(entry.nullifierHash);
        
        require(verifier.verify(proof, inputs), "Invalid proof");
    }

    function _toBatchInsertionProofInputs(
        BatchInsertionEntry calldata batch,
        uint256 prevNumberOfLeaves,
        uint256[] memory newRegistryLeaves,
        uint256 oldRegistrySubtreeHash,
        uint256 nullifierRootBefore,
        uint256 nullifierRootAfter,
        uint256[] memory nullifierPrevLeaves,
        uint256[] memory nullifierNewLeaves
    ) internal view returns (bytes32[] memory inputs) {
        // Append into public inputs
        inputs = new bytes32[](10 + (batch.size * 3) + (MERKLE_DEPTH * 2));
        BinaryIMTData storage tree = _trees[_currentTreeNumber];
        for (uint256 i; i < batch.size; i++) {
            inputs[i] = bytes32(newRegistryLeaves[i]);
            inputs[batch.size + 10 + batch.newRegistrySubtrees.length + i] = bytes32(nullifierPrevLeaves[i]);
            inputs[batch.size * 2 + 10 + batch.newRegistrySubtrees.length + i] = bytes32(nullifierNewLeaves[i]);
        }
        inputs[batch.size] = bytes32(prevNumberOfLeaves); // registry leaves length
        inputs[batch.size + 1] = bytes32(tree.zeroes[0]);
        inputs[batch.size + 2] = bytes32(nullifierRootBefore);
        inputs[batch.size + 3] = bytes32(nullifierRootAfter);
        inputs[batch.size + 4] = bytes32(prevNumberOfLeaves); // nullifier start index
        inputs[batch.size + 5] = bytes32(batch.newRegistryRoot);
        inputs[batch.size + 6] = bytes32(prevNumberOfLeaves + batch.size); // new registry leaves length
        inputs[batch.size + 7] = bytes32(tree.zeroHash);
        inputs[batch.size + 8] = bytes32(oldRegistrySubtreeHash);
        inputs[batch.size + 9] = bytes32(batch.newRegistrySubtreeHash);
        for (uint256 i; i < batch.newRegistrySubtrees.length; i++) {
            inputs[batch.size + 10 + i] = bytes32(batch.newRegistrySubtrees[i]);
        }
    }

    function _insertBatch(
        BatchInsertionEntry calldata batch,
        uint256[] memory newRegistryLeaves
    ) internal returns (uint256 newNullifierRoot, uint256[] memory updatedNullifierLeaves, uint256[] memory newNullifierLeaves) {
        if (_isRegistryTreeFull()) {
            _createTree();
            _trees[_currentTreeNumber]._insertBatch(
                batch.newRegistryRoot, 
                newRegistryLeaves,
                batch.newRegistrySubtreeHash, 
                batch.newRegistrySubtrees
            );
            (newNullifierRoot, updatedNullifierLeaves, newNullifierLeaves) = _nullifierTrees[_currentTreeNumber].insertBatch(
                batch.lowNullifierIndices,
                batch.newNullifierNodes
            );
        } else {
            uint256 oldRoot = _trees[_currentTreeNumber].root;
            uint256 oldNullifierRoot = _nullifierTrees[_currentTreeNumber].root;
            _trees[_currentTreeNumber]._insertBatch(
                batch.newRegistryRoot, 
                newRegistryLeaves,
                batch.newRegistrySubtreeHash, 
                batch.newRegistrySubtrees
            );
            (newNullifierRoot, updatedNullifierLeaves, newNullifierLeaves) = _nullifierTrees[_currentTreeNumber].insertBatch(
                batch.lowNullifierIndices,
                batch.newNullifierNodes
            );
            _pastRegistryRoots[_currentTreeNumber][oldRoot] = block.timestamp;
            _pastNullifierRoots[_currentTreeNumber][oldNullifierRoot] = block.timestamp;
        }
    }

    function _insert(
        uint256 registryLeaf,
        uint256 nullifier,
        uint256 lowNullifierIndex
    ) internal returns (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) {
        treeNumber = _currentTreeNumber;
        if (_isRegistryTreeFull()) {
            _createTree();
            treeNumber = _currentTreeNumber;
            registryRoot = _trees[treeNumber].insert(registryLeaf);
            nullifierRoot = _nullifierTrees[treeNumber].insertAt(lowNullifierIndex, nullifier, nullifier);
        } else {
            uint256 oldRoot = _trees[treeNumber].root;
            uint256 oldNullifierRoot = _nullifierTrees[treeNumber].root;
            registryRoot = _trees[treeNumber].insert(registryLeaf);
            nullifierRoot = _nullifierTrees[treeNumber].insertAt(lowNullifierIndex, nullifier, nullifier);
            _pastRegistryRoots[treeNumber][oldRoot] = block.timestamp;
            _pastNullifierRoots[treeNumber][oldNullifierRoot] = block.timestamp;
        }
    }

    function roots(uint256 treeNumber) public view returns (uint256 registryRoot, uint256 nullifierRoot) {
        return (_trees[treeNumber].root, _nullifierTrees[treeNumber].root);
    }

    function currentTrees() public view returns (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) {
        return (_currentTreeNumber, _trees[_currentTreeNumber].root, _nullifierTrees[_currentTreeNumber].root);
    }

    function validRoots(uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) public view returns (bool) {
        return _isValidRegistryRootNative(treeNumber, registryRoot) && _isValidNullifierRootNative(treeNumber, nullifierRoot);
    }

    function validRoots(
        uint256 treeNumber, 
        uint256 registryRoot, 
        uint256 nullifierRoot, 
        uint256 sourceChainId, 
        bytes calldata sourceChainProof
    ) public view returns (bool valid, string memory reason) {
        return _validateRegistryAndNullifierRootsCrossChain(treeNumber, registryRoot, nullifierRoot, sourceChainId, sourceChainProof);
    }

    function getPendingEntries() public view returns (AccountEntry[] memory entries) {
        uint256 length = _pendingIndex - _currentBatchStartIndex;
        entries = new AccountEntry[](length);
        for (uint256 i; i < length; i++) {
            entries[i] = _pendingEntries[_currentBatchStartIndex + i];
        }
        return entries;
    }

    function isNullifierHashUsed(uint256 nullifierHash) external view returns (bool) {
        return _nullifierHashes[nullifierHash];
    }

    function getNullifierTree(
        uint256 treeNumber
    ) external view returns (
        uint256 root,
        uint256 depth,
        Node[] memory nodes,
        uint256[] memory leaves,
        uint256 numOfLeaves
    ) {
        IndexedMerkleTree storage tree = _nullifierTrees[treeNumber];
        nodes = new Node[](tree.numOfLeaves);
        leaves = new uint256[](tree.numOfLeaves);
        for (uint256 i; i < tree.numOfLeaves; i++) {
            nodes[i] = tree.nodes[i];
            leaves[i] = tree.leaves[i];
        }
        return (tree.root, tree.depth, nodes, leaves, tree.numOfLeaves);
    }

    function getRegistryTree(
        uint256 treeNumber
    ) external view returns (
        uint256 root,
        uint256 depth,
        uint256[] memory zeroes,
        uint256[2][] memory lastSubtrees,
        uint256 lastSubtreeHash,
        uint256 zeroHash,
        uint256 numOfLeaves
    ) {
        BinaryIMTData storage tree = _trees[treeNumber];
        zeroes = new uint256[](tree.depth);
        lastSubtrees = new uint256[2][](tree.depth);
        for (uint256 i; i < tree.depth; i++) {
            zeroes[i] = tree.zeroes[i];
            lastSubtrees[i] = tree.lastSubtrees[i];
        }
        return (tree.root, tree.depth, zeroes, lastSubtrees, tree.lastSubtreeHash, tree.zeroHash, tree.numberOfLeaves);
    }
    // TODO: Update these to work with nullifier tree setup
    ///////////////////////

    // function verifyInRegistry(
    //     RegistrySignals calldata signals,
    //     bytes32 messageHash,
    //     bytes32 nullifierHash,
    //     bytes calldata proof
    // ) external view returns (bool) {
    //     (bool validRoot,) = _isValidRoot(signals.treeNumber, signals.root, signals.sourceChainId, signals.proof);
    //     if (validRoot) {
    //         return
    //             _verifySignatureProof(
    //                 signals.root,
    //                 messageHash,
    //                 nullifierHash,
    //                 proof
    //             );
    //     } else {
    //         return false;
    //     }
    // }

    // function verifyInRegistryWithRole(
    //     RegistrySignals calldata signals,
    //     bytes32 messageHash,
    //     uint256 signerRole,
    //     bytes32 nullifierHash,
    //     bytes calldata proof
    // ) external view returns (bool) {
    //     (bool validRoot,) = _isValidRoot(signals.treeNumber, signals.root, signals.sourceChainId, signals.proof);
    //     if (validRoot) {
    //         return
    //             _verifySignatureProofWithRole(
    //                 signals.root,
    //                 messageHash,
    //                 signerRole,
    //                 nullifierHash,
    //                 proof
    //             );
    //     } else {
    //         return false;
    //     }
    // }

    // function verifyInRegistryWithAddressAndRole(
    //     RegistrySignals calldata signals,
    //     bytes32 messageHash,
    //     address account,
    //     uint256 signerRole,
    //     bytes32 nullifierHash,
    //     bytes calldata proof
    // ) external view returns (bool) {
    //     (bool validRoot,) = _isValidRoot(signals.treeNumber, signals.root, signals.sourceChainId, signals.proof);
    //     if (validRoot) {
    //         return
    //             _verifySignatureProofWithAddressAndRole(
    //                 signals.root,
    //                 messageHash,
    //                 account,
    //                 signerRole,
    //                 nullifierHash,
    //                 proof
    //             );
    //     } else {
    //         return false;
    //     }
    // }

    ///////////////////////

    function _init(uint256 index) private {
        uint256 zeroValue = uint256(
            keccak256(abi.encodePacked(uint256(index)))
        ) >> 8;
        _trees[index].init(poseidon2, MERKLE_DEPTH, zeroValue);
        _nullifierTrees[index].init(poseidon2, MERKLE_DEPTH * 2);
    }

    function _createTree() internal {
        unchecked {
            ++_currentTreeNumber;
        }
        _init(_currentTreeNumber);
    }

    function _isRegistryTreeFull() internal view returns (bool) {
        return _trees[_currentTreeNumber].numberOfLeaves == 2 ** MERKLE_DEPTH;
    }

    // TODO: Update this to work with nullifier tree setup
    function _isValidRoot(
        uint256 treeNumber,
        uint256 merkleRoot,
        uint256 sourceChainId,
        bytes calldata sourceProof
    ) internal virtual view returns (bool valid, string memory reason) {
        if (sourceChainId == block.chainid) {
            return (_isValidRegistryRootNative(treeNumber, merkleRoot), "");
        } else {
            return _isValidRootCrossChain(treeNumber, merkleRoot, sourceChainId, sourceProof);
        }
    }

    function _isValidRegistryRootNative(
        uint256 treeNumber,
        uint256 merkleRoot
    ) internal view returns (bool) {
        return _trees[treeNumber].root == merkleRoot || _pastRegistryRoots[treeNumber][merkleRoot] > 0;
    }

    function _isValidNullifierRootNative(
        uint256 treeNumber,
        uint256 merkleRoot
    ) internal view returns (bool) {
        if (_nullifierTrees[treeNumber].root == merkleRoot) return true;
        else {
            uint256 timestamp = _pastNullifierRoots[treeNumber][merkleRoot];
            return
                timestamp > 0 &&
                _isWithinRootValidityDuration(timestamp);
        }
    }

    // TODO: Update this to work with nullifier tree setup
    function _isValidRootCrossChain(
        uint256 treeNumber,
        uint256 merkleRoot,
        uint256 sourceChainId,
        bytes calldata sourceProof
    ) internal virtual view returns (bool valid, string memory reason) {
        (
            uint32 chainId,
            address emittingContract,
            bytes memory topics,
            bytes memory unindexedData
        ) = ICrossL2ProverV2(crossL2Prover).validateEvent(sourceProof);
        if (emittingContract != address(this)) {
            return (false, "Invalid emitting contract");
        }

        // Topics array items:
        // 0: event signature hash
        // 1: tree number
        // 2: root
        bytes32[] memory topicsArray = new bytes32[](3);
        if (topics.length < 96) {
            return (false, "Invalid topics length"); // 3 * 32 bytes
        }
        assembly {
            let topicsPtr := add(topics, 32)  // Skip length prefix
            for { let i := 0 } lt(i, 3) { i := add(i, 1) } {
                mstore(
                    add(add(topicsArray, 32), mul(i, 32)),
                    mload(add(topicsPtr, mul(i, 32)))
                )
            }
        }

        if (topicsArray[0] != keccak256("RegistryRoot(uint256,uint256,uint64,uint256)")) {
            return (false, "Invalid event signature");
        }
        if (topicsArray[1] != bytes32(treeNumber)) {
            return (false, "Invalid tree number");
        }
        if (topicsArray[2] != bytes32(merkleRoot)) {
            return (false, "Invalid registry root");
        }
        
        (
            uint64 emittedChainId,
            uint256 emittedTimestamp
        ) = abi.decode(unindexedData, (uint64, uint256));
        if (
            emittedChainId != sourceChainId 
            || uint64(chainId) != sourceChainId
        ) {
            return (false, "Invalid source chain ID");
        }
        if (!_isWithinRootValidityDuration(emittedTimestamp)) {
            return (false, "Invalid timestamp");
        }
        return (true, "");
    }

    function _validateRegistryAndNullifierRootsCrossChain(
        uint256 treeNumber,
        uint256 registryRoot,
        uint256 nullifierRoot,
        uint256 sourceChainId,
        bytes calldata sourceProof
    ) internal virtual view returns (bool valid, string memory reason) {
        (
            uint32 chainId,
            address emittingContract,
            bytes memory topics,
            bytes memory unindexedData
        ) = ICrossL2ProverV2(crossL2Prover).validateEvent(sourceProof);
        if (emittingContract != address(this)) {
            return (false, "Invalid emitting contract");
        }

        // Topics array items:
        // 0: event signature hash
        // 1: tree number
        // 2: root
        //event RootsUpdated(uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot, uint256 chainId, uint256 timestamp);
        bytes32[] memory topicsArray = new bytes32[](4);
        if (topics.length < 96) {
            return (false, "Invalid topics length"); // 3 * 32 bytes
        }
        assembly {
            let topicsPtr := add(topics, 32)  // Skip length prefix
            for { let i := 0 } lt(i, 4) { i := add(i, 1) } {
                mstore(
                    add(add(topicsArray, 32), mul(i, 32)),
                    mload(add(topicsPtr, mul(i, 32)))
                )
            }
        }

        if (topicsArray[0] != keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)")) {
            return (false, "Invalid event signature");
        }
        if (topicsArray[1] != bytes32(treeNumber)) {
            return (false, "Invalid tree number");
        }
        if (topicsArray[2] != bytes32(registryRoot)) {
            return (false, "Invalid registry root");
        }
        if (topicsArray[3] != bytes32(nullifierRoot)) {
            return (false, "Invalid nullifier root");
        }
        
        (
            uint256 emittedChainId,
            uint256 emittedTimestamp
        ) = abi.decode(unindexedData, (uint256, uint256));
        if (
            emittedChainId != sourceChainId 
            || chainId != sourceChainId
        ) {
            return (false, "Invalid source chain ID");
        }
        if (!_isWithinRootValidityDuration(emittedTimestamp)) {
            return (false, "Invalid timestamp");
        }
        return (true, "");
    }

    function _isWithinRootValidityDuration(uint256 timestamp) internal view returns (bool) {
        return block.timestamp - timestamp < ROOT_VALIDITY_DURATION;
    }

    // TODO: Update these to work with nullifier tree and new proof setup
    ///////////////////////

    // function _verifySignatureProof(
    //     uint256 registryRoot,
    //     bytes32 messageHash,
    //     bytes32 nullifierHash,
    //     bytes calldata proof
    // ) internal virtual view returns (bool) {
    //     bytes32[] memory publicInputs = new bytes32[](3);
    //     publicInputs[0] = bytes32(registryRoot);
    //     publicInputs[1] = messageHash;
    //     publicInputs[2] = nullifierHash;
    //     return
    //         RegistryHonkVerifierLib.verify(
    //             proof,
    //             publicInputs
    //         );
    // }

    // function _verifySignatureProofWithRole(
    //     uint256 registryRoot,
    //     bytes32 messageHash,
    //     uint256 signerRole,
    //     bytes32 nullifierHash,
    //     bytes calldata proof
    // ) internal virtual view returns (bool) {
    //     bytes32[] memory publicInputs = new bytes32[](4);
    //     publicInputs[0] = bytes32(registryRoot);
    //     publicInputs[1] = messageHash;
    //     publicInputs[2] = bytes32(signerRole);
    //     publicInputs[3] = nullifierHash;
    //     return
    //         RegistryWithRoleHonkVerifierLib.verify(
    //             proof,
    //             publicInputs
    //         );
    // }

    // function _verifySignatureProofWithAddressAndRole(
    //     uint256 registryRoot,
    //     bytes32 messageHash,
    //     address account,
    //     uint256 signerRole,
    //     bytes32 nullifierHash,
    //     bytes calldata proof
    // ) internal virtual view returns (bool) {
    //     bytes32[] memory publicInputs = new bytes32[](5);
    //     publicInputs[0] = bytes32(registryRoot);
    //     publicInputs[1] = messageHash;
    //     publicInputs[2] = bytes32(uint256(uint160(account)));
    //     publicInputs[3] = bytes32(signerRole);
    //     publicInputs[4] = nullifierHash;
    //     return
    //         RegistryWithAddressRoleHonkVerifierLib.verify(
    //             proof,
    //             publicInputs
    //         );
    // }

    ///////////////////////
}
