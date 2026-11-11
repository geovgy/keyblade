// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Test} from "forge-std/Test.sol";
import {AccountRegistry} from "../../../src/core/AccountRegistry.sol";
import {IAccountRegistry} from "../../../src/core/interfaces/IAccountRegistry.sol";
import {AccountEntry} from "../../../src/core/types/AccountRegistryTypes.sol";
import {IndexedMerkleTree, IndexedMerkleTreeLib, Node} from "../../../src/utils/libraries/IndexedMerkleTree.sol";
import {IVerifier} from "../../../src/verifiers/interfaces/IVerifier.sol";
import {MockVerifier} from "../../utils/mocks/MockVerifier.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

contract AccountRegistryHarness is AccountRegistry {
    constructor(IPoseidon2 hash, IVerifier proofVerifier) AccountRegistry(hash, proofVerifier) {}

    function fillCurrentRegistryTree() external {
        _trees[currentEpoch].size = 2 ** MERKLE_DEPTH;
    }
}

contract AccountRegistryTest is Test {
    using IndexedMerkleTreeLib for IndexedMerkleTree;

    AccountRegistryHarness internal registry;
    MockVerifier internal verifier;
    IPoseidon2 internal poseidon2;
    IndexedMerkleTree internal expectedNullifierTree;

    function setUp() public {
        poseidon2 = IPoseidon2(address(new Poseidon2Yul_BN254()));
        verifier = new MockVerifier();
        registry = new AccountRegistryHarness(poseidon2, IVerifier(address(verifier)));
        vm.warp(1000);
    }

    function _rootsHash(uint256 epoch) internal view returns (uint256) {
        (uint256 registryRoot, uint256 nullifierRoot) = registry.roots(epoch);
        return poseidon2.hash_2(registryRoot, nullifierRoot);
    }

    function _entry(uint256 seed) internal view returns (AccountEntry memory) {
        uint256 epoch = registry.currentEpoch();
        uint256 rootsHash = _rootsHash(epoch);
        return AccountEntry({
            authTreeEpoch: epoch,
            previousTreeEpoch: epoch,
            authRootsHash: rootsHash,
            previousRootsHash: rootsHash,
            nonceRootsHash: rootsHash,
            registryLeaf: seed,
            nonceNullifier: seed + 100,
            updateNullifier: seed + 200
        });
    }

    function test_initialRootsAndUnusedNonce() public {
        uint256 rootsHash = _rootsHash(0);
        assertTrue(registry.isValidRootsHash(rootsHash));
        assertEq(registry.rootsEpoch(rootsHash), 0);
        assertFalse(registry.isNonceNullifierUsed(123));
        (uint256 epoch, uint256 index) = registry.nonceNullifierLeaves(123);
        assertEq(epoch, 0);
        assertEq(index, 0);
        vm.warp(0);
        assertFalse(registry.isValidRootsHash(123));
        assertFalse(registry.validRoots(0, 0, 0));
    }

    function test_setAccountInsertsBothNullifiersAndTracksNonce() public {
        AccountEntry memory entry = _entry(1);
        uint256 updateKey = poseidon2.hash_2(0, entry.updateNullifier);
        expectedNullifierTree.init(address(poseidon2), 64);
        expectedNullifierTree.insertAt(0, entry.nonceNullifier, entry.nonceNullifier);
        uint256 lowIndex = updateKey > entry.nonceNullifier ? 1 : 0;
        expectedNullifierTree.insertAt(lowIndex, updateKey, updateKey);

        vm.expectEmit(address(registry));
        emit IAccountRegistry.AccountSet(0, 0, entry.registryLeaf, 0, entry.updateNullifier, entry.nonceNullifier);
        registry.setAccount(entry, "");

        (uint256 registryRoot, uint256 nullifierRoot) = registry.roots(0);
        assertEq(registryRoot, entry.registryLeaf);
        assertEq(nullifierRoot, expectedNullifierTree.root);
        (uint256 epoch, uint256 index) = registry.nonceNullifierLeaves(entry.nonceNullifier);
        assertEq(epoch, 0);
        assertEq(index, 1);
        assertTrue(registry.isNonceNullifierUsed(entry.nonceNullifier));
        (,, Node[] memory nodes,, uint256 count) = registry.getNullifierTree(0);
        assertEq(count, 3);
        assertEq(nodes[index].key, entry.nonceNullifier);
        assertEq(nodes[index].value, entry.nonceNullifier);
        assertEq(nodes[2].key, updateKey);
        assertEq(nodes[2].value, updateKey);
        assertTrue(registry.validRoots(0, registryRoot, nullifierRoot));
        assertFalse(registry.validRoots(1, registryRoot, nullifierRoot));
    }

    function test_publicInputsMatchRegistrySetABI() public {
        uint256 nonceRootsHash = _rootsHash(0);
        registry.setAccount(_entry(1), "");
        registry.fillCurrentRegistryTree();
        registry.setAccount(_entry(2), "");
        AccountEntry memory entry = _entry(3);
        entry.authTreeEpoch = 0;
        entry.authRootsHash = _rootsHash(0);
        entry.nonceRootsHash = nonceRootsHash;
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("AccountRegistry"),
                keccak256("1"),
                block.chainid,
                address(registry)
            )
        );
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
        inputs[9] = bytes32(uint256(domain) >> 128);
        inputs[10] = bytes32(uint256(domain) & type(uint128).max);
        vm.expectCall(address(verifier), abi.encodeCall(IVerifier.verify, (hex"1234", inputs)));
        registry.setAccount(entry, hex"1234");
    }

    function test_lowIndexHintsMatchAutomaticInsertion() public {
        AccountEntry memory entry = _entry(1);
        registry.setAccount(entry, "");
        (uint256 expectedRegistryRoot, uint256 expectedNullifierRoot) = registry.roots(0);
        uint256 updateKey = poseidon2.hash_2(0, entry.updateNullifier);
        uint256 updateLowIndex = updateKey > entry.nonceNullifier ? 1 : 0;

        // Either predecessor can be supplied independently, including sentinel index zero.
        for (uint256 hints = 1; hints < 4; hints++) {
            AccountRegistry hintedRegistry = new AccountRegistry(poseidon2, IVerifier(address(verifier)));
            uint256 search = hintedRegistry.NO_LOW_NULLIFIER_INDEX();
            hintedRegistry.setAccount(entry, "", hints & 1 != 0 ? 0 : search, hints & 2 != 0 ? updateLowIndex : search);
            (uint256 registryRoot, uint256 nullifierRoot) = hintedRegistry.roots(0);
            assertEq(registryRoot, expectedRegistryRoot);
            assertEq(nullifierRoot, expectedNullifierRoot);
            (uint256 epoch, uint256 index) = hintedRegistry.nonceNullifierLeaves(entry.nonceNullifier);
            assertEq(epoch, 0);
            assertEq(index, 1);
        }
    }

    function test_invalidNonceHintRevertsAtomically() public {
        AccountEntry memory entry = _entry(1);
        uint256 search = registry.NO_LOW_NULLIFIER_INDEX();
        vm.expectRevert("IndexedMerkleTree: previous index must be less than the number of leaves");
        registry.setAccount(entry, "", 1, search);
        assertEq(_rootsHash(0), entry.previousRootsHash);
        assertFalse(registry.isNonceNullifierUsed(entry.nonceNullifier));
    }

    function test_invalidUpdateHintRevertsAtomically() public {
        AccountEntry memory entry = _entry(1);
        // The nonce is inserted at index one before this invalid update index is checked.
        vm.expectRevert("IndexedMerkleTree: previous index must be less than the number of leaves");
        registry.setAccount(entry, "", 0, 2);
        assertEq(_rootsHash(0), entry.previousRootsHash);
        assertFalse(registry.isNonceNullifierUsed(entry.nonceNullifier));
    }

    function test_nonceCannotBeReusedInEpochZero() public {
        AccountEntry memory entry = _entry(1);
        registry.setAccount(entry, "");
        vm.expectRevert("Nonce nullifier already used");
        registry.setAccount(entry, "");
    }

    function test_duplicateUpdateAgainstLivePastRootsRevertsAtomically() public {
        AccountEntry memory entry = _entry(1);
        registry.setAccount(entry, "");
        uint256 rootsHash = _rootsHash(0);
        entry.registryLeaf = 2;
        entry.nonceNullifier++;
        vm.expectRevert("IndexedMerkleTree: new node next key must be greater than previous node next key or be 0");
        registry.setAccount(entry, "");
        assertEq(_rootsHash(0), rootsHash);
        assertFalse(registry.isNonceNullifierUsed(entry.nonceNullifier));

        uint256 updateKey = poseidon2.hash_2(0, entry.updateNullifier);
        uint256 updateLowIndex = updateKey > entry.nonceNullifier ? 3 : 0;
        vm.expectRevert("IndexedMerkleTree: new node next key must be greater than previous node next key or be 0");
        registry.setAccount(entry, "", 1, updateLowIndex);
        assertEq(_rootsHash(0), rootsHash);
        assertFalse(registry.isNonceNullifierUsed(entry.nonceNullifier));
    }

    function test_invalidProofDoesNotConsumeNonceOrChangeRoots() public {
        AccountEntry memory entry = _entry(1);
        verifier.enableChainIdCheck(true, block.chainid + 1);
        vm.expectRevert("Invalid proof");
        registry.setAccount(entry, "");
        assertFalse(registry.isNonceNullifierUsed(entry.nonceNullifier));
        assertEq(_rootsHash(0), entry.previousRootsHash);
    }

    function test_rejectsUntrustedRootsForEveryContext() public {
        AccountEntry memory entry = _entry(1);
        uint256 rootsHash = entry.authRootsHash;
        entry.authRootsHash = 123;
        vm.expectRevert("Invalid auth roots");
        registry.setAccount(entry, "");
        entry.authRootsHash = rootsHash;
        entry.previousRootsHash = 123;
        vm.expectRevert("Invalid previous roots");
        registry.setAccount(entry, "");
        entry.previousRootsHash = rootsHash;
        entry.nonceRootsHash = 123;
        vm.expectRevert("Invalid nonce roots");
        registry.setAccount(entry, "");
    }

    function test_rejectsWrongAuthAndPreviousEpochs() public {
        AccountEntry memory entry = _entry(1);
        entry.authTreeEpoch = 1;
        vm.expectRevert("Invalid auth tree epoch");
        registry.setAccount(entry, "");
        entry.authTreeEpoch = 0;
        entry.previousTreeEpoch = 1;
        vm.expectRevert("Invalid previous tree epoch");
        registry.setAccount(entry, "");
    }

    function test_rootPairsExpireTogetherAndCannotBeMixed() public {
        AccountEntry memory entry = _entry(1);
        (uint256 oldRegistryRoot, uint256 oldNullifierRoot) = registry.roots(0);
        registry.setAccount(entry, "");
        (uint256 registryRoot, uint256 nullifierRoot) = registry.roots(0);
        assertFalse(registry.validRoots(0, oldRegistryRoot, nullifierRoot));
        assertFalse(registry.validRoots(0, registryRoot, oldNullifierRoot));
        vm.warp(block.timestamp + registry.ROOT_VALIDITY_DURATION());
        assertTrue(registry.isValidRootsHash(entry.previousRootsHash));
        vm.warp(block.timestamp + 1);
        assertFalse(registry.isValidRootsHash(entry.previousRootsHash));
        assertTrue(registry.validRoots(0, registryRoot, nullifierRoot));
    }

    function test_expiredRootsRejectedForEveryContext() public {
        uint256 expiredHash = _rootsHash(0);
        registry.setAccount(_entry(1), "");
        vm.warp(block.timestamp + registry.ROOT_VALIDITY_DURATION() + 1);
        AccountEntry memory entry = _entry(2);
        uint256 currentHash = entry.authRootsHash;
        entry.authRootsHash = expiredHash;
        vm.expectRevert("Invalid auth roots");
        registry.setAccount(entry, "");
        entry.authRootsHash = currentHash;
        entry.previousRootsHash = expiredHash;
        vm.expectRevert("Invalid previous roots");
        registry.setAccount(entry, "");
        entry.previousRootsHash = currentHash;
        entry.nonceRootsHash = expiredHash;
        vm.expectRevert("Invalid nonce roots");
        registry.setAccount(entry, "");
    }

    function test_rolloverUpdatesPreviousEpochAndNewEpochPairs() public {
        registry.setAccount(_entry(1), "");
        AccountEntry memory entry = _entry(2);
        (uint256 oldRegistryRoot,) = registry.roots(0);
        registry.fillCurrentRegistryTree();
        registry.setAccount(entry, "");
        assertEq(registry.currentEpoch(), 1);
        (uint256 epoch, uint256 index) = registry.nonceNullifierLeaves(entry.nonceNullifier);
        assertEq(epoch, 1);
        assertEq(index, 1);
        (,, Node[] memory oldNodes,, uint256 oldCount) = registry.getNullifierTree(0);
        // The old nullifier tree gains only the update; its registry stays fixed.
        assertEq(oldCount, 4);
        assertEq(oldNodes[3].key, poseidon2.hash_2(0, entry.updateNullifier));
        (uint256 rootAfter,) = registry.roots(0);
        assertEq(rootAfter, oldRegistryRoot);
        (,, Node[] memory newNodes,, uint256 newCount) = registry.getNullifierTree(1);
        assertEq(newCount, 2);
        assertEq(newNodes[1].key, entry.nonceNullifier);
        assertEq(registry.rootsEpoch(_rootsHash(1)), 1);
        assertEq(registry.rootsEpoch(_rootsHash(0)), 0);
        vm.warp(block.timestamp + registry.ROOT_VALIDITY_DURATION() + 1);
        assertFalse(registry.isValidRootsHash(entry.previousRootsHash));
        assertTrue(registry.isValidRootsHash(_rootsHash(0)));
        assertTrue(registry.isValidRootsHash(_rootsHash(1)));
    }

    function test_authPreviousAndNonceCanUseDifferentEpochs() public {
        registry.setAccount(_entry(1), "");
        AccountEntry memory first = _entry(2);
        registry.fillCurrentRegistryTree();
        registry.setAccount(first, "");
        AccountEntry memory entry = _entry(3);
        entry.authTreeEpoch = 0;
        entry.authRootsHash = _rootsHash(0);
        // Nonce stays in epoch 1, independently of the owner in epoch 0.
        registry.setAccount(entry, "");
        assertTrue(registry.isNonceNullifierUsed(entry.nonceNullifier));
        assertTrue(registry.isValidRootsHash(entry.authRootsHash));
    }

    function test_sameRawUpdateNullifierIsScopedToEachEpoch() public {
        registry.setAccount(_entry(1), "");
        registry.fillCurrentRegistryTree();
        registry.setAccount(_entry(2), "");
        AccountEntry memory entry = _entry(3);
        entry.updateNullifier = 201;
        registry.setAccount(entry, "");
        (,, Node[] memory nodes,,) = registry.getNullifierTree(1);
        assertEq(nodes[3].key, poseidon2.hash_2(1, 201));
    }

    function test_nonceCannotBeReusedAcrossEpochs() public {
        registry.setAccount(_entry(1), "");
        registry.fillCurrentRegistryTree();
        registry.setAccount(_entry(2), "");
        AccountEntry memory entry = _entry(3);
        entry.nonceNullifier = 101;
        vm.expectRevert("Nonce nullifier already used");
        registry.setAccount(entry, "");
    }
}
