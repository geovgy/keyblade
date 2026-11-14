// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Test} from "forge-std/Test.sol";
import {AccountRegistry} from "../../../src/core/AccountRegistry.sol";
import {AccountEntry} from "../../../src/core/types/AccountRegistryTypes.sol";
import {SNARK_SCALAR_FIELD} from "../../../src/utils/Constants.sol";
import {IVerifier} from "../../../src/verifiers/interfaces/IVerifier.sol";
import {MockVerifier} from "../../utils/mocks/MockVerifier.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

contract FuzzAccountRegistryTest is Test {
    AccountRegistry internal registry;
    IPoseidon2 internal poseidon2;

    function setUp() public {
        poseidon2 = IPoseidon2(address(new Poseidon2Yul_BN254()));
        registry = new AccountRegistry(poseidon2, IVerifier(address(new MockVerifier())));
        vm.warp(1000);
    }

    function testFuzz_setAccountAndRootValidity(uint256 registryLeaf, uint96 timePassed) public {
        registryLeaf = bound(registryLeaf, 1, SNARK_SCALAR_FIELD - 1);
        (uint256 epoch, uint256 oldRegistryRoot, uint256 oldNullifierRoot) = registry.currentTrees();
        uint256 oldHash = poseidon2.hash_3(epoch, oldRegistryRoot, oldNullifierRoot);
        AccountEntry memory entry = AccountEntry({
            authTreeEpoch: epoch,
            previousTreeEpoch: epoch,
            authRootsHash: oldHash,
            previousRootsHash: oldHash,
            nonceRootsHash: oldHash,
            registryLeaf: registryLeaf,
            nonceNullifier: 101,
            updateNullifier: 201
        });
        registry.setAccount(entry, "");
        (uint256 registryRoot, uint256 nullifierRoot) = registry.roots(epoch);
        vm.warp(block.timestamp + timePassed);
        assertEq(
            registry.validRoots(epoch, oldRegistryRoot, oldNullifierRoot),
            timePassed <= registry.ROOT_VALIDITY_DURATION()
        );
        assertTrue(registry.validRoots(epoch, registryRoot, nullifierRoot));
        assertFalse(registry.validRoots(epoch, oldRegistryRoot, nullifierRoot));
        assertFalse(registry.validRoots(epoch, registryRoot, oldNullifierRoot));
        assertTrue(registry.isNonceNullifierUsed(entry.nonceNullifier));
    }
}
