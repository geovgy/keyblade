// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {BaseERC4337V08Test} from "../../utils/BaseERC4337V08Test.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {AccountAuthorization} from "../../../src/core/AccountAuthorization.sol";
import {IAccountRegistry} from "../../../src/core/interfaces/IAccountRegistry.sol";
import {AccountRegistry} from "../../../src/core/AccountRegistry.sol";
import {AccountEntry, AuthInputs} from "../../../src/core/types/AccountRegistryTypes.sol";
import {AccountV08} from "../../../src/aa/accounts/AccountV08.sol";
import {AccountFactory} from "../../../src/aa/accounts/AccountFactory.sol";
import {IVerifier} from "../../../src/verifiers/interfaces/IVerifier.sol";
import {HonkVerifier} from "../../../src/verifiers/AccountSignatureHonkVerifier.sol";
import {MockVerifier} from "../../utils/mocks/MockVerifier.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

contract AuthorizationTest is BaseERC4337V08Test {
    AccountRegistry internal registry;
    AccountAuthorization internal authorization;
    IPoseidon2 internal poseidon2;
    AccountFactory internal factory;
    AccountV08 internal implementation;
    address internal constant TEST_ENTRY_POINT = address(0x4337);

    struct Fixture {
        AuthInputs auth;
        bytes proof;
        uint256 registryLeaf;
        uint256 nullifierRoot;
        bytes permission;
    }

    function setUp() public {
        poseidon2 = IPoseidon2(address(new Poseidon2Yul_BN254()));
        registry = new AccountRegistry(poseidon2, IVerifier(address(new MockVerifier())));
        authorization =
            new AccountAuthorization(IAccountRegistry(address(registry)), IVerifier(address(new HonkVerifier())));
        factory = new AccountFactory();
        implementation = new AccountV08(TEST_ENTRY_POINT, address(registry), address(authorization));
        vm.warp(1000);
    }

    function _fixture(string memory name) internal view returns (Fixture memory f) {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/test/fixtures/auth/", name, ".json"));
        f.auth = AuthInputs({
            rootsHash: uint256(vm.parseJsonBytes32(json, ".rootsHash")),
            account: vm.parseJsonBytes32(json, ".account"),
            nullifier: vm.parseJsonBytes32(json, ".nullifier"),
            isOwner: vm.parseJsonBool(json, ".isOwner"),
            permissionHash: bytes20(uint160(uint256(vm.parseJsonBytes32(json, ".permissionHash")))),
            messageHash: vm.parseJsonBytes32(json, ".messageHash")
        });
        f.proof = vm.parseJsonBytes(json, ".proof");
        f.permission = vm.parseJsonBytes(json, ".permission");
        f.registryLeaf = uint256(vm.parseJsonBytes32(json, ".registryLeaf"));
        f.nullifierRoot = uint256(vm.parseJsonBytes32(json, ".nullifierRoot"));
    }

    function _register(Fixture memory f) internal {
        (uint256 root, uint256 nullifierRoot) = registry.roots(0);
        uint256 initialHash = poseidon2.hash_3(0, root, nullifierRoot);
        // Registry mutation uses a mock verifier; authorization uses the generated Solidity verifier.
        registry.setAccount(
            AccountEntry({
                authTreeEpoch: 0,
                previousTreeEpoch: 0,
                authRootsHash: initialHash,
                previousRootsHash: initialHash,
                nonceRootsHash: initialHash,
                registryLeaf: f.registryLeaf,
                nonceNullifier: 101,
                updateNullifier: 201
            }),
            ""
        );
        (root, nullifierRoot) = registry.roots(0);
        assertEq(root, f.registryLeaf);
        assertEq(nullifierRoot, f.nullifierRoot);
        assertEq(poseidon2.hash_3(0, root, nullifierRoot), f.auth.rootsHash);
    }

    function _account(Fixture memory f) internal returns (AccountV08) {
        if (!f.auth.isOwner) {
            AccountV08.SignerPermission memory permission = abi.decode(f.permission, (AccountV08.SignerPermission));
            vm.etch(permission.account, address(implementation).code);
            AccountV08 account = AccountV08(payable(permission.account));
            account.initialize(f.auth.account, block.chainid);
            return account;
        }
        return AccountV08(payable(factory.createAccount(address(implementation), f.auth.account, block.chainid, 0)));
    }

    function _signature(Fixture memory f) internal pure returns (bytes memory) {
        return abi.encode(
            AccountV08.HonkSignature({
                proof: f.proof,
                rootsHash: f.auth.rootsHash,
                nullifier: f.auth.nullifier,
                isOwner: f.auth.isOwner,
                permission: f.permission
            })
        );
    }

    function _checkOwner(string memory name) internal {
        Fixture memory f = _fixture(name);
        _register(f);
        assertTrue(authorization.verifyAuth(f.auth, f.proof));
        AccountV08 account = _account(f);
        bytes memory signature = _signature(f);
        assertEq(account.isValidSignature(f.auth.messageHash, signature), IERC1271.isValidSignature.selector);
        // Each half of the full 256-bit message must be bound by the proof.
        assertEq(account.isValidSignature(f.auth.messageHash ^ bytes32(uint256(1)), signature), bytes4(0));
        assertEq(account.isValidSignature(f.auth.messageHash ^ bytes32(uint256(1) << 128), signature), bytes4(0));
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = signature;
        vm.prank(TEST_ENTRY_POINT);
        assertEq(account.validateUserOp(op, f.auth.messageHash, 0), 0);
        vm.prank(TEST_ENTRY_POINT);
        assertEq(account.validateUserOp(op, bytes32(0), 0), 1);
    }

    function test_realProofForPlainOwner() public {
        _checkOwner("owner");
    }

    function test_realProofBindsRegistrySizeSeparatelyFromRawRoot() public {
        Fixture memory f = _fixture("owner");
        _register(f);
        assertEq(registry.rootsRegistrySize(f.auth.rootsHash), 1);
        assertTrue(authorization.verifyAuth(f.auth, f.proof));
        vm.mockCall(
            address(registry), abi.encodeCall(IAccountRegistry.rootsRegistrySize, (f.auth.rootsHash)), abi.encode(2)
        );
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
    }

    function test_realProofUsesSizeAtHistoricalRootsAfterTreeGrowth() public {
        Fixture memory f = _fixture("owner");
        _register(f);
        registry.setAccount(
            AccountEntry({
                authTreeEpoch: 0,
                previousTreeEpoch: 0,
                authRootsHash: f.auth.rootsHash,
                previousRootsHash: f.auth.rootsHash,
                nonceRootsHash: f.auth.rootsHash,
                registryLeaf: 999,
                nonceNullifier: 102,
                updateNullifier: 202
            }), ""
        );
        (uint256 root, uint256 nullifierRoot) = registry.roots(0);
        assertEq(registry.rootsRegistrySize(poseidon2.hash_3(0, root, nullifierRoot)), 2);
        assertEq(registry.rootsRegistrySize(f.auth.rootsHash), 1);
        assertTrue(authorization.verifyAuth(f.auth, f.proof));
        vm.warp(vm.getBlockTimestamp() + registry.ROOT_VALIDITY_DURATION() + 1);
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
    }

    function test_realProofForBlindedOwner() public {
        _checkOwner("blinded-owner");
    }

    function test_realPasskeyProofAuthorizesItsOwner() public {
        _checkOwner("passkey-owner");
    }

    function test_realProofForNonOwnerSignerCannotBecomeOwner() public {
        Fixture memory f = _fixture("signer");
        _register(f);
        assertTrue(authorization.verifyAuth(f.auth, f.proof));
        AccountV08 account = _account(f);
        assertEq(account.isValidSignature(f.auth.messageHash, _signature(f)), bytes4(0));
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = _signature(f);
        vm.prank(TEST_ENTRY_POINT);
        assertEq(account.validateUserOp(op, f.auth.messageHash, 0), 0);
        f.auth.isOwner = true;
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
        assertEq(account.isValidSignature(f.auth.messageHash, _signature(f)), bytes4(0));
    }

    function test_realProofRejectsWidenedPermission() public {
        Fixture memory f = _fixture("signer");
        _register(f);
        AccountV08 account = _account(f);
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = _signature(f);
        vm.prank(TEST_ENTRY_POINT);
        assertEq(account.validateUserOp(op, f.auth.messageHash, 0), 0);

        // Removing the expiry passes the local policy checks but changes its proven hash.
        AccountV08.SignerPermission memory permission = abi.decode(f.permission, (AccountV08.SignerPermission));
        permission.endTime = 0;
        f.permission = abi.encode(permission);
        op.signature = _signature(f);
        vm.prank(TEST_ENTRY_POINT);
        assertEq(account.validateUserOp(op, f.auth.messageHash, 0), 1);

        f.auth.permissionHash = bytes20(uint160(f.auth.permissionHash) + 1);
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
    }

    function test_realProofRejectsAlteredInputsAndProof() public {
        Fixture memory f = _fixture("owner");
        _register(f);
        uint256 rootsHash = f.auth.rootsHash;
        f.auth.rootsHash = rootsHash + 1;
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
        f.auth.rootsHash = rootsHash;
        f.auth.account = bytes32(uint256(f.auth.account) + 1);
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
        f.auth.account = bytes32(uint256(f.auth.account) - 1);
        f.auth.nullifier = bytes32(uint256(f.auth.nullifier) + 1);
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
        f.auth.nullifier = bytes32(uint256(f.auth.nullifier) - 1);
        f.auth.isOwner = false;
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
        f.auth.isOwner = true;
        assertFalse(authorization.verifyAuth(f.auth, hex"1234"));
        f.proof[0] = bytes1(uint8(f.proof[0]) ^ 1);
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
    }

    function test_realProofCannotAuthorizeAnotherAccount() public {
        Fixture memory f = _fixture("owner");
        _register(f);
        AccountV08 other = AccountV08(
            payable(factory.createAccount(
                    address(implementation), bytes32(uint256(f.auth.account) + 1), block.chainid, 0
                ))
        );
        assertEq(other.isValidSignature(f.auth.messageHash, _signature(f)), bytes4(0));
    }

    function _checkEntryPoint(string memory fixtureName) internal {
        vm.chainId(31337);
        _etchEntryPoint();
        Fixture memory f = _fixture(fixtureName);
        _register(f);
        AccountV08 localImplementation =
            new AccountV08(address(entryPoint()), address(registry), address(authorization));
        // Fixed sender makes the signed UserOperation fixture reproducible off chain.
        address sender = address(0xa11ce);
        vm.etch(sender, address(localImplementation).code);
        AccountV08 account = AccountV08(payable(sender));
        account.initialize(f.auth.account, block.chainid);
        vm.deal(sender, 1 ether);
        PackedUserOperation memory op =
            _getUserOp(sender, 0, abi.encodeCall(BaseAccount.execute, (address(0xbeef), 0.1 ether, bytes(""))), "");
        op.accountGasLimits = bytes32((uint256(20_000_000) << 128) | 100_000);
        op.preVerificationGas = 300_000;
        op.gasFees = bytes32((uint256(1) << 128) | 1);
        op.signature = _signature(f);
        assertEq(_getUserOpHash(op), f.auth.messageHash);
        _sendUserOperation(op, makeAddr("bundler"));
        assertEq(address(0xbeef).balance, 0.1 ether);
        assertEq(entryPoint().getNonce(sender, 0), 1);
    }

    function test_realProofExecutesThroughEntryPoint() public {
        _checkEntryPoint("userop");
    }

    function test_realPermissionedProofExecutesThroughEntryPoint() public {
        _checkEntryPoint("restricted-userop");
    }

    function test_realProofHonorsRootExpiry() public {
        Fixture memory f = _fixture("owner");
        _register(f);
        registry.setAccount(
            AccountEntry({
                authTreeEpoch: 0,
                previousTreeEpoch: 0,
                authRootsHash: f.auth.rootsHash,
                previousRootsHash: f.auth.rootsHash,
                nonceRootsHash: f.auth.rootsHash,
                registryLeaf: 123,
                nonceNullifier: 102,
                updateNullifier: 202
            }),
            ""
        );
        vm.warp(vm.getBlockTimestamp() + registry.ROOT_VALIDITY_DURATION());
        assertTrue(authorization.verifyAuth(f.auth, f.proof));
        vm.warp(vm.getBlockTimestamp() + 1);
        assertFalse(authorization.verifyAuth(f.auth, f.proof));
    }
}
