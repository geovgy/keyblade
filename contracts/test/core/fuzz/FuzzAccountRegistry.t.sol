// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import "forge-std/Test.sol";
import {Field} from "poseidon2-evm/bn254/solidity/Field.sol";
import "../../../src/core/AccountRegistry.sol";
import "../../../src/core/types/AccountRegistryTypes.sol";
import {LeanIMTData, LeanIMT} from "../../../src/utils/libraries/lean-imt/LeanIMT.sol";
import {Poseidon2Lib} from "../../../src/utils/libraries/Poseidon2Lib.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {HuffDeployer} from "foundry-huff/HuffDeployer.sol";
import "../../../src/utils/Constants.sol";
import {MockVerifier} from "../../utils/mocks/MockVerifier.sol";
import {IVerifier} from "../../../src/verifiers/interfaces/IVerifier.sol";
import {Poseidon2HashLib} from "../../../src/utils/libraries/Poseidon2HashLib.sol";
import {IndexedMerkleTree, IndexedMerkleTreeLib} from "../../../src/utils/libraries/IndexedMerkleTree.sol";

contract FuzzAccountRegistryTest is Test {
    using IndexedMerkleTreeLib for IndexedMerkleTree;
    using LeanIMT for LeanIMTData;
    using Poseidon2HashLib for address;

    AccountRegistry public registry;
    LeanIMTData public tree;
    IndexedMerkleTree public nullifierTree;
    address public poseidon2;

    function _hashLeaf(
        address account,
        uint256 merkleRoot
    ) internal pure returns (uint256) {
        return Field.toUint256(
            Poseidon2Lib.hash([
                Field.toField(account),
                Field.toFieldUnchecked(merkleRoot)
            ])
        );
    }

    function _toZeroValue(uint256 treeNumber) internal pure returns (uint256) {
        return uint256(
            keccak256(abi.encodePacked(uint256(treeNumber)))
        ) >> 8;
    }

    function setUp() public {
        // poseidon2 = address(new Poseidon2Yul());
        poseidon2 = HuffDeployer.deploy("../lib/poseidon2-evm/src/bn254/huff/Poseidon2");
        MockVerifier verifier = new MockVerifier();
        registry = new AccountRegistry(IPoseidon2(poseidon2), ICrossL2ProverV2(address(0x1)), IVerifier(address(verifier)), new uint256[](0), new IVerifier[](0));
        tree.init(poseidon2);
        nullifierTree.init(poseidon2, 64);

        vm.warp(block.timestamp + 100000);
    }

    function testFuzz_setAccountAndRootValidity(uint256 registryLeaf, uint96 timePassed) public {
        vm.assume(registryLeaf < SNARK_SCALAR_FIELD && registryLeaf != 0);
        (, uint256 oldRegistryRoot, uint256 oldNullifierRoot) = registry.currentTrees();
        uint256 nullifier = poseidon2.hash([uint256(uint160(address(this))), registryLeaf]);
        uint256 nullifierHash = poseidon2.hash([0, uint256(uint160(address(this))), nullifier]);
        AccountEntry memory entry = AccountEntry({
            role: 2,
            treeNumber: 0,
            registryRoot: oldRegistryRoot,
            nullifierRoot: oldNullifierRoot,
            authRegistryRoot: oldRegistryRoot,
            authNullifierRoot: oldNullifierRoot,
            registryLeaf: registryLeaf,
            updNullifier: nullifier,
            regNullifier: nullifierHash,
            timestamp: block.timestamp
        });
        tree.insert(registryLeaf);
        nullifierTree.insert(nullifier, nullifier);
        uint256 expectedRegistryRoot = tree.root();
        vm.expectEmit();
        emit AccountRegistry.RootsUpdated(0, expectedRegistryRoot, nullifierTree.root, block.chainid, block.timestamp);
        vm.expectEmit();
        emit AccountRegistry.AccountSet(0, 0, registryLeaf, 0, nullifier, nullifierHash, false, 0);
        // registry.setAccount(entry, bytes(""), false);
        registry.setAccountNow(entry, bytes(""), 0);

        (uint256 registryRoot, uint256 nullifierRoot) = registry.roots(0);
        assertEq(registryRoot, tree.root(), "Registry root mismatch");
        assertEq(nullifierRoot, nullifierTree.root, "Nullifier root mismatch");

        vm.warp(block.timestamp + timePassed);
        
        if (timePassed < registry.ROOT_VALIDITY_DURATION()) {
            assertTrue(registry.validRoots(0, oldRegistryRoot, oldNullifierRoot));
        } else {
            // Assert all past registry roots are valid + past nullifier roots are expired
            assertFalse(registry.validRoots(0, registryRoot, oldNullifierRoot));
            assertFalse(registry.validRoots(0, oldRegistryRoot, oldNullifierRoot));
        }
        assertTrue(registry.validRoots(0, registryRoot, nullifierRoot));
        assertTrue(registry.validRoots(0, oldRegistryRoot, nullifierRoot));
    }
}
