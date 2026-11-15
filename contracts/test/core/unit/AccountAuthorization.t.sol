// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Test} from "forge-std/Test.sol";
import {AccountAuthorization} from "../../../src/core/AccountAuthorization.sol";
import {IAccountAuthorization} from "../../../src/core/interfaces/IAccountAuthorization.sol";
import {AccountRegistry} from "../../../src/core/AccountRegistry.sol";
import {IAccountRegistry} from "../../../src/core/interfaces/IAccountRegistry.sol";
import {AccountEntry, AuthInputs} from "../../../src/core/types/AccountRegistryTypes.sol";
import {IVerifier} from "../../../src/verifiers/interfaces/IVerifier.sol";
import {MockVerifier} from "../../utils/mocks/MockVerifier.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

contract AccountAuthorizationTest is Test {
    AccountRegistry internal registry;
    AccountAuthorization internal authorization;
    MockVerifier internal verifier;
    IPoseidon2 internal poseidon2;

    function setUp() public {
        poseidon2 = IPoseidon2(address(new Poseidon2Yul_BN254()));
        registry = new AccountRegistry(poseidon2, IVerifier(address(new MockVerifier())));
        verifier = new MockVerifier();
        authorization = new AccountAuthorization(IAccountRegistry(address(registry)), IVerifier(address(verifier)));
        vm.warp(1000);
    }

    function _rootsHash() internal view returns (uint256) {
        (uint256 root, uint256 nullifierRoot) = registry.roots(0);
        return poseidon2.hash_3(0, root, nullifierRoot);
    }

    function _auth() internal view returns (AuthInputs memory) {
        return AuthInputs({
            rootsHash: _rootsHash(),
            account: bytes32(uint256(123)),
            nullifier: bytes32(uint256(456)),
            isOwner: true,
            permissionHash: bytes20(uint160(789)),
            messageHash: 0x9d447d956f18f06efc4e1fa2b715e6a46fe680d3d35e1ebe90b9d56ad1eddca1
        });
    }

    function test_immutableDependencies() public view {
        assertEq(address(authorization.registry()), address(registry));
        assertEq(address(authorization.verifier()), address(verifier));
    }

    function test_verifyAuthMatchesPrivateEpochCircuitABI() public {
        AuthInputs memory auth = _auth();
        // A valid roots hash is sufficient; authorization does not read epoch metadata.
        vm.mockCallRevert(address(registry), abi.encodeCall(IAccountRegistry.rootsEpoch, (auth.rootsHash)), "unused");
        bytes32[] memory inputs = new bytes32[](8);
        inputs[0] = bytes32(auth.rootsHash);
        inputs[1] = auth.account;
        inputs[2] = auth.nullifier;
        inputs[3] = bytes32(uint256(1));
        inputs[4] = bytes32(uint256(789));
        inputs[5] = bytes32(uint256(0x9d447d956f18f06efc4e1fa2b715e6a4));
        inputs[6] = bytes32(uint256(0x6fe680d3d35e1ebe90b9d56ad1eddca1));
        inputs[7] = bytes32(registry.rootsRegistrySize(auth.rootsHash));
        vm.expectCall(address(verifier), abi.encodeCall(IVerifier.verify, (hex"1234", inputs)));
        assertTrue(authorization.verifyAuth(auth, hex"1234"));

        auth.isOwner = false;
        inputs[3] = bytes32(0);
        vm.expectCall(address(verifier), abi.encodeCall(IVerifier.verify, (hex"5678", inputs)));
        assertTrue(authorization.verifyAuth(auth, hex"5678"));
    }

    function test_verifyAuthRejectsUnknownRootsHash() public view {
        AuthInputs memory auth = _auth();
        auth.rootsHash = 123;
        assertFalse(authorization.verifyAuth(auth, ""));
    }

    function test_sameRootsWithDifferentEpochAreNotLive() public view {
        AuthInputs memory auth = _auth();
        assertTrue(authorization.verifyAuth(auth, ""));
        (uint256 root, uint256 nullifierRoot) = registry.roots(0);
        auth.rootsHash = poseidon2.hash_3(1, root, nullifierRoot);
        assertFalse(authorization.verifyAuth(auth, ""));
    }

    function test_verifyAuthHonorsRootExpiry() public {
        AuthInputs memory auth = _auth();
        registry.setAccount(
            AccountEntry({
                authTreeEpoch: 0,
                previousTreeEpoch: 0,
                authRootsHash: auth.rootsHash,
                previousRootsHash: auth.rootsHash,
                nonceRootsHash: auth.rootsHash,
                registryLeaf: 1,
                nonceNullifier: 101,
                updateNullifier: 201
            }),
            ""
        );
        vm.warp(vm.getBlockTimestamp() + registry.ROOT_VALIDITY_DURATION());
        assertTrue(authorization.verifyAuth(auth, ""));
        vm.warp(vm.getBlockTimestamp() + 1);
        assertFalse(authorization.verifyAuth(auth, ""));
        auth.rootsHash = _rootsHash();
        assertTrue(authorization.verifyAuth(auth, ""));
    }

    function test_verifyAuthRejectsFalseAndRevertingVerifier() public {
        AuthInputs memory auth = _auth();
        bytes memory selector = abi.encodeWithSelector(IVerifier.verify.selector);
        vm.mockCall(address(verifier), selector, abi.encode(false));
        assertFalse(authorization.verifyAuth(auth, ""));
        vm.clearMockedCalls();
        vm.mockCallRevert(address(verifier), selector, "invalid proof");
        assertFalse(authorization.verifyAuth(auth, ""));
    }

    function test_constructorRejectsMissingDependencies() public {
        vm.expectRevert(IAccountAuthorization.CannotBeNullAddress.selector);
        new AccountAuthorization(IAccountRegistry(address(0)), IVerifier(address(verifier)));
        vm.expectRevert(IAccountAuthorization.CannotBeNullAddress.selector);
        new AccountAuthorization(IAccountRegistry(address(registry)), IVerifier(address(0)));
    }
}
