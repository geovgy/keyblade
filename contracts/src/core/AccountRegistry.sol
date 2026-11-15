// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {IAccountRegistry} from "./interfaces/IAccountRegistry.sol";
import {AccountEntry, NonceNullifierLeaf} from "./types/AccountRegistryTypes.sol";
import {
    IndexedMerkleTreeLib,
    IndexedMerkleTree,
    Node
} from "indexed-merkle-tree/contracts/src/IndexedMerkleTreePoseidon2.sol";
import {IVerifier} from "../verifiers/interfaces/IVerifier.sol";
import {LeanIMT, LeanIMTData} from "../utils/libraries/lean-imt/LeanIMT.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

contract AccountRegistry is IAccountRegistry, EIP712 {
    using LeanIMT for LeanIMTData;
    using IndexedMerkleTreeLib for IndexedMerkleTree;

    IPoseidon2 public immutable poseidon2;
    IVerifier public immutable verifier;

    bytes32 private immutable eip712DomainHi;
    bytes32 private immutable eip712DomainLo;

    uint8 internal constant MERKLE_DEPTH = 32;
    uint256 public constant ROOT_VALIDITY_DURATION = 5 minutes;
    uint256 public constant NO_LOW_NULLIFIER_INDEX = type(uint256).max;

    uint256 public currentEpoch;
    mapping(uint256 epoch => LeanIMTData) internal _trees;
    mapping(uint256 epoch => IndexedMerkleTree) internal _nullifierTrees;

    // Each hash commits to the epoch and its registry and nullifier roots.
    mapping(uint256 rootsHash => bool active) internal _activeRoots;
    mapping(uint256 rootsHash => uint256 validUntil) internal _retiredRoots;
    mapping(uint256 rootsHash => uint256 epoch) public rootsEpoch;

    // Index zero is the nullifier tree sentinel, so {0, 0} always means unused.
    mapping(uint256 nonceNullifier => NonceNullifierLeaf leaf) public nonceNullifierLeaves;

    // The upstream automatic insertion does not reject duplicate update keys.
    mapping(uint256 epoch => mapping(uint256 updateNullifier => bool used)) internal _updateNullifiers;

    // Leaf count at each root pair, including roots retained during the grace period.
    mapping(uint256 rootsHash => uint256 size) public rootsRegistrySize;

    constructor(IPoseidon2 poseidon2_, IVerifier verifier_) EIP712("AccountRegistry", "1") {
        if (address(poseidon2_) == address(0)) revert CannotBeNullAddress();
        if (address(verifier_) == address(0)) revert CannotBeNullAddress();
        poseidon2 = poseidon2_;
        verifier = verifier_;
        _init(currentEpoch);

        uint256 domainHash = uint256(_domainSeparatorV4());
        eip712DomainHi = bytes32(domainHash >> 128);
        eip712DomainLo = bytes32(domainHash & type(uint128).max);
    }

    function setAccount(AccountEntry calldata entry, bytes calldata proof) external {
        _setAccount(entry, proof, NO_LOW_NULLIFIER_INDEX, NO_LOW_NULLIFIER_INDEX);
    }

    /// @param nonceLowNullifierIndex Predecessor in the insertion epoch; use NO_LOW_NULLIFIER_INDEX to search.
    /// @param updateLowNullifierIndex Predecessor in the previous epoch, after inserting the nonce if epochs match.
    /// Use NO_LOW_NULLIFIER_INDEX to search for this predecessor independently.
    function setAccount(
        AccountEntry calldata entry,
        bytes calldata proof,
        uint256 nonceLowNullifierIndex,
        uint256 updateLowNullifierIndex
    ) external {
        _setAccount(entry, proof, nonceLowNullifierIndex, updateLowNullifierIndex);
    }

    function _setAccount(
        AccountEntry calldata entry,
        bytes calldata proof,
        uint256 nonceLowNullifierIndex,
        uint256 updateLowNullifierIndex
    ) internal {
        _verifyAccountEntry(entry, proof);
        _updateNullifiers[entry.previousTreeEpoch][entry.updateNullifier] = true;

        uint256 epoch = currentEpoch;
        if (_trees[epoch].size == 2 ** MERKLE_DEPTH) {
            currentEpoch = ++epoch;
            _init(epoch);
        }

        _retireRoots(epoch);
        if (entry.previousTreeEpoch != epoch) {
            _retireRoots(entry.previousTreeEpoch);
        }

        uint256 registryIndex = _trees[epoch].size;
        _trees[epoch].insert(entry.registryLeaf);
        uint256 nonceIndex = _nullifierTrees[epoch].numOfLeaves;
        _insertNullifier(epoch, entry.nonceNullifier, nonceLowNullifierIndex);
        nonceNullifierLeaves[entry.nonceNullifier] = NonceNullifierLeaf(epoch, nonceIndex);

        // Updates invalidate the previous leaf in its epoch, even after rollover.
        _insertNullifier(entry.previousTreeEpoch, entry.updateNullifier, updateLowNullifierIndex);

        _activateRoots(epoch);
        if (entry.previousTreeEpoch != epoch) {
            _activateRoots(entry.previousTreeEpoch);
        }
        emit AccountSet(
            epoch,
            registryIndex,
            entry.registryLeaf,
            entry.previousTreeEpoch,
            entry.updateNullifier,
            entry.nonceNullifier
        );
    }

    function _verifyAccountEntry(AccountEntry calldata entry, bytes calldata proof) internal view {
        require(!isNonceNullifierUsed(entry.nonceNullifier), "Nonce nullifier already used");
        require(!_updateNullifiers[entry.previousTreeEpoch][entry.updateNullifier], "Update nullifier already used");
        require(isValidRootsHash(entry.authRootsHash), "Invalid auth roots");
        require(isValidRootsHash(entry.previousRootsHash), "Invalid previous roots");
        require(isValidRootsHash(entry.nonceRootsHash), "Invalid nonce roots");
        require(rootsEpoch[entry.authRootsHash] == entry.authTreeEpoch, "Invalid auth tree epoch");
        require(rootsEpoch[entry.previousRootsHash] == entry.previousTreeEpoch, "Invalid previous tree epoch");

        // registry_set: public arguments, then RegistrySetResult in declaration order.
        bytes32[] memory inputs = new bytes32[](11);
        inputs[0] = bytes32(block.chainid);
        inputs[1] = bytes32(entry.authTreeEpoch);
        inputs[2] = bytes32(entry.previousTreeEpoch);
        inputs[3] = bytes32(entry.authRootsHash);
        inputs[4] = bytes32(entry.previousRootsHash);
        inputs[5] = bytes32(entry.nonceRootsHash);
        inputs[6] = bytes32(entry.registryLeaf);
        inputs[7] = bytes32(entry.nonceNullifier);
        inputs[8] = bytes32(entry.updateNullifier);
        inputs[9] = eip712DomainHi;
        inputs[10] = eip712DomainLo;
        require(verifier.verify(proof, inputs), "Invalid proof");
    }

    function isNonceNullifierUsed(uint256 nonceNullifier) public view returns (bool) {
        NonceNullifierLeaf memory leaf = nonceNullifierLeaves[nonceNullifier];
        return leaf.epoch != 0 || leaf.leafIndex != 0;
    }

    function isValidRootsHash(uint256 rootsHash) public view returns (bool) {
        uint256 validUntil = _retiredRoots[rootsHash];
        return _activeRoots[rootsHash] || (validUntil != 0 && validUntil >= block.timestamp);
    }

    function roots(uint256 epoch) public view returns (uint256 registryRoot, uint256 nullifierRoot) {
        return (_trees[epoch].root(), _nullifierTrees[epoch].root);
    }

    function currentTrees() public view returns (uint256 epoch, uint256 registryRoot, uint256 nullifierRoot) {
        (registryRoot, nullifierRoot) = roots(currentEpoch);
        return (currentEpoch, registryRoot, nullifierRoot);
    }

    function validRoots(uint256 epoch, uint256 registryRoot, uint256 nullifierRoot) public view returns (bool) {
        uint256 rootsHash = poseidon2.hash_3(epoch, registryRoot, nullifierRoot);
        return isValidRootsHash(rootsHash) && rootsEpoch[rootsHash] == epoch;
    }

    function getNullifierTree(uint256 epoch)
        external
        view
        returns (uint256 root, uint256 depth, Node[] memory nodes, uint256[] memory leaves, uint256 numOfLeaves)
    {
        IndexedMerkleTree storage tree = _nullifierTrees[epoch];
        nodes = new Node[](tree.numOfLeaves);
        leaves = new uint256[](tree.numOfLeaves);
        for (uint256 i; i < tree.numOfLeaves; i++) {
            nodes[i] = tree.nodes[i];
            leaves[i] = tree.leaves[i];
        }
        return (tree.root, tree.depth, nodes, leaves, tree.numOfLeaves);
    }

    function getRegistryTree(uint256 epoch) external view returns (uint256 root, uint256 depth, uint256 numOfLeaves) {
        return (_trees[epoch].root(), _trees[epoch].depth, _trees[epoch].size);
    }

    function _insertNullifier(uint256 epoch, uint256 key, uint256 lowIndex) internal {
        IndexedMerkleTree storage tree = _nullifierTrees[epoch];
        require(tree.numOfLeaves < 2 ** tree.depth, "Nullifier tree is full");
        if (lowIndex == NO_LOW_NULLIFIER_INDEX) {
            tree.insert(key, key);
        } else {
            tree.insertAt(lowIndex, key, key);
        }
    }

    function _init(uint256 epoch) internal {
        _trees[epoch].init(address(poseidon2));
        _nullifierTrees[epoch].init(address(poseidon2), MERKLE_DEPTH * 2);
        _activateRoots(epoch);
    }

    function _retireRoots(uint256 epoch) internal {
        (uint256 registryRoot, uint256 nullifierRoot) = roots(epoch);
        uint256 rootsHash = poseidon2.hash_3(epoch, registryRoot, nullifierRoot);
        _activeRoots[rootsHash] = false;
        _retiredRoots[rootsHash] = block.timestamp + ROOT_VALIDITY_DURATION;
    }

    function _activateRoots(uint256 epoch) internal {
        (uint256 registryRoot, uint256 nullifierRoot) = roots(epoch);
        uint256 rootsHash = poseidon2.hash_3(epoch, registryRoot, nullifierRoot);
        _activeRoots[rootsHash] = true;
        rootsEpoch[rootsHash] = epoch;
        rootsRegistrySize[rootsHash] = _trees[epoch].size;
    }
}
