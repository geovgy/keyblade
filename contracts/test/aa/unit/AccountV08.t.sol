// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {PackedUserOperation} from "account-abstraction/core/UserOperationLib.sol";
import {IAccountRegistry} from "../../../src/core/interfaces/IAccountRegistry.sol";
import {AccountAuthorization} from "../../../src/core/AccountAuthorization.sol";
import {IAccountAuthorization} from "../../../src/core/interfaces/IAccountAuthorization.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {AccountRegistry} from "../../../src/core/AccountRegistry.sol";
import {AuthInputs} from "../../../src/core/types/AccountRegistryTypes.sol";
import {BaseERC4337V08Test} from "../../utils/BaseERC4337V08Test.sol";
import {MOCK_HONK_PROOF} from "../../utils/Constants.sol";
import {AccountV08} from "../../../src/aa/accounts/AccountV08.sol";
import {AccountFactory} from "../../../src/aa/accounts/AccountFactory.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {MockVerifier} from "../../utils/mocks/MockVerifier.sol";
import {IVerifier} from "../../../src/verifiers/interfaces/IVerifier.sol";

contract AccountV08Test is BaseERC4337V08Test {
    address internal implementation;
    AccountFactory internal factory;
    AccountV08 internal account;
    AccountRegistry internal registry;
    MockVerifier internal mockVerifier;
    AccountAuthorization internal authorization;
    uint256 internal rootsHash;

    uint64 initialChainId;
    uint256 nonce = 1;

    bytes32 owner = bytes32(0x1234567890123456789012345678901234567890123456789012345678901234);

    function setUp() public {
        initialChainId = uint64(block.chainid);
        mockVerifier = new MockVerifier();

        // Create contracts
        address poseidon2 = address(new Poseidon2Yul_BN254());
        registry = new AccountRegistry(IPoseidon2(poseidon2), IVerifier(address(mockVerifier)));
        authorization = new AccountAuthorization(IAccountRegistry(address(registry)), IVerifier(address(mockVerifier)));
        (uint256 registryRoot, uint256 nullifierRoot) = registry.roots(0);
        rootsHash = IPoseidon2(poseidon2).hash_3(0, registryRoot, nullifierRoot);
        factory = new AccountFactory();
        implementation = address(new AccountV08(
            address(entryPoint()),
            address(registry),
            address(authorization)
        ));
        account = AccountV08(payable(factory.createAccount(
            address(implementation),

            owner,
            initialChainId,
            1
        )));

        // Etch entrypoint
        _etchEntryPoint();

    }

    function test_owner() public view {
        assertEq(account.owner(), owner);
    }

    function test_verifier() public view {
        assertEq(address(account.verifier()), address(authorization));
    }

    function test_registry() public view {
        (IAccountRegistry registry_, uint256 chainId) = account.registry();
        assertEq(address(registry_), address(registry));
        assertEq(chainId, initialChainId);
    }

    function test_isValidSignature() public {
        vm.warp(1000000);

        bytes32 message = keccak256("Hello World!");

        bytes memory signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: true,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: bytes("")
            })
        );
        assertEq(
            account.isValidSignature(message, signature),
            IERC1271.isValidSignature.selector
        );

        vm.chainId(uint256(initialChainId) + 1);
        vm.warp(1000001);

        assertNotEq(block.chainid, initialChainId);
        assertEq(
            account.isValidSignature(message, signature),
            IERC1271.isValidSignature.selector
        );
    }

    function test_validateUserOp_adminRole() public {
        vm.warp(1000000);

        
        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            bytes(""),
            bytes("")
        );
        bytes32 userOpHash = _getUserOpHash(userOp);

        uint256 missingAccountFunds = 0.001 ether;
        vm.deal(address(account), 0.5 ether);
        assertEq(address(account).balance, 0.5 ether);

        // Validate against the local registry
        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: true,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: bytes("")
            })
        );

        vm.prank(address(entryPoint()));
        uint256 validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 0);

        // After the local chain ID changes
        vm.chainId(uint256(initialChainId) + 1);
        vm.warp(1000001);
        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: true,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: bytes("")
            })
        );

        assertNotEq(block.chainid, initialChainId);

        vm.prank(address(entryPoint()));
        validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 0);
    }

    function test_validateUserOp_spenderRole_unlimited() public {
        vm.warp(1000000);

        
        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            bytes(""),
            bytes("")
        );
        bytes32 userOpHash = _getUserOpHash(userOp);

        uint256 missingAccountFunds = 0.001 ether;
        vm.deal(address(account), 0.5 ether);
        assertEq(address(account).balance, 0.5 ether);

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(account),
                chainId: 0,
                startTime: 0,
                endTime: 0,
                callData: bytes("")
            })
        );

        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );

        vm.prank(address(entryPoint()));
        uint256 validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 0);
    }

    function test_validateUserOp_spenderRole_accountRestricted() public {
        
        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            bytes(""),
            bytes("")
        );
        bytes32 userOpHash = _getUserOpHash(userOp);

        uint256 missingAccountFunds = 0.001 ether;
        vm.deal(address(account), 0.5 ether);
        assertEq(address(account).balance, 0.5 ether);

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(vm.addr(uint256(keccak256("differentAccount")))),
                chainId: 0,
                startTime: 0,
                endTime: 0,
                callData: bytes("")
            })
        );

        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );

        vm.prank(address(entryPoint()));
        uint256 validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 1, "account is different");
    }

    function test_validateUserOp_spenderRole_chainIdRestricted() public {
        vm.warp(1000000);

        uint64 permittedChainId = uint64(block.chainid);
        
        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            bytes(""),
            bytes("")
        );
        bytes32 userOpHash = _getUserOpHash(userOp);

        uint256 missingAccountFunds = 0.001 ether;
        vm.deal(address(account), 0.5 ether);
        assertEq(address(account).balance, 0.5 ether);

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(account),
                chainId: permittedChainId,
                startTime: 0,
                endTime: 0,
                callData: bytes("")
            })
        );

        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );

        vm.prank(address(entryPoint()));
        uint256 validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 0);

        // Revert if chainId is not permitted
        vm.chainId(uint256(initialChainId) + 1);
        vm.warp(1000001);

        vm.prank(address(entryPoint()));
        validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 1);
    }

    function test_validateUserOp_spenderRole_startTimeRestricted() public {
        uint256 startTime = block.timestamp + 1000;
        
        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            bytes(""),
            bytes("")
        );
        bytes32 userOpHash = _getUserOpHash(userOp);

        uint256 missingAccountFunds = 0.001 ether;
        vm.deal(address(account), 0.5 ether);
        assertEq(address(account).balance, 0.5 ether);

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(account),
                chainId: 0,
                startTime: startTime,
                endTime: 0,
                callData: bytes("")
            })
        );

        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );

        vm.prank(address(entryPoint()));
        uint256 validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 1, "startTime is greater than block.timestamp");

        vm.warp(startTime);
        vm.prank(address(entryPoint()));
        validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 0, "startTime equals block.timestamp");
    }

    function test_validateUserOp_spenderRole_endTimeRestricted() public {
        uint256 endTime = block.timestamp + 1000;
        
        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            bytes(""),
            bytes("")
        );
        bytes32 userOpHash = _getUserOpHash(userOp);

        uint256 missingAccountFunds = 0.001 ether;
        vm.deal(address(account), 0.5 ether);
        assertEq(address(account).balance, 0.5 ether);

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(account),
                chainId: 0,
                startTime: 0,
                endTime: endTime,
                callData: bytes("")
            })
        );

        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );

        vm.prank(address(entryPoint()));
        uint256 validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 0, "endTime is greater than block.timestamp");

        vm.warp(endTime);
        vm.prank(address(entryPoint()));
        validationData = account.validateUserOp(userOp, userOpHash, missingAccountFunds);
        assertEq(validationData, 0, "endTime equals block.timestamp");

        vm.warp(endTime + 1);
        vm.prank(address(entryPoint()));
        validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 1, "endTime is less than block.timestamp");
    }

    function test_validateUserOp_spenderRole_callDataRestricted() public {
        address recipient = vm.addr(1908568294652903456);
        address invalidRecipient = vm.addr(13756987569847652349856);

        uint256 missingAccountFunds = 0.001 ether;
        vm.deal(address(account), 1 ether);
        assertEq(address(account).balance, 1 ether);

        bytes memory callData = abi.encodeWithSelector(
            BaseAccount.execute.selector,
            recipient,
            0.5 ether,
            bytes("")
        );

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(account),
                chainId: 0,
                startTime: 0,
                endTime: 0,
                callData: callData
            })
        );

        bytes memory signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );

        // Validate userOp with correct callData
        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            callData,
            bytes("")
        );
        bytes32 userOpHash = _getUserOpHash(userOp);
        userOp.signature = signature;
        
        vm.prank(address(entryPoint()));
        uint256 validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 0, "validation data should be 0");

        // Validate userOp with incorrect callData
        userOp.callData = abi.encodeWithSelector(
            BaseAccount.execute.selector,
            invalidRecipient,
            0.5 ether,
            bytes("")
        );

        vm.prank(address(entryPoint()));
        validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 1, "validation data should be 1");
    }

    function test_execute_adminRole() public {
        vm.warp(1000000);

        address recipient = vm.addr(1908568294652903456);
        

        vm.deal(address(account), 1 ether);

        // Call execute func
        // Only the entry point should call this function
        vm.startPrank(vm.addr(101));
        vm.expectRevert();
        account.execute(recipient, 0.5 ether, bytes(""));
        vm.stopPrank();

        bytes memory callData = abi.encodeWithSelector(
            BaseAccount.execute.selector,
            recipient,
            0.5 ether,
            bytes("")
        );

        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            callData,
            bytes("")
        );
        
        // Validate against the local registry
        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: true,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: bytes("")
            })
        );
        
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        address bundler = vm.addr(102);
        uint256 prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertEq(recipient.balance, 0.5 ether);
        assertEq(address(account).balance, 0.5 ether - prefund);

        // After the local chain ID changes
        vm.chainId(uint256(initialChainId) + 1);
        
        vm.deal((address(account)), 1 ether);

        vm.warp(1000001);
        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: true,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: bytes("")
            })
        );

        uint256 prevBalance = recipient.balance;
        userOp.nonce = 1;
        ops[0] = userOp;

        entryPoint().handleOps(ops, payable(bundler));

        console2.log("Recipient:", recipient);

        assertNotEq(block.chainid, initialChainId);
        assertEq(recipient.balance, prevBalance + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    function test_execute_spenderRole_unlimited() public {
        vm.warp(1000000);

        address recipient = vm.addr(1908568294652903456);


        vm.deal(address(account), 1 ether);

        bytes memory callData = abi.encodeWithSelector(
            BaseAccount.execute.selector,
            recipient,
            0.5 ether,
            bytes("")
        );

        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            callData,
            bytes("")
        );

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(account),
                chainId: 0,
                startTime: 0,
                endTime: 0,
                callData: bytes("")
            })
        );
        
        // Validate against the local registry
        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );
        
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        address bundler = vm.addr(102);
        uint256 prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertEq(recipient.balance, 0.5 ether);
        assertEq(address(account).balance, 0.5 ether - prefund);

        // After the local chain ID changes
        vm.chainId(uint256(initialChainId) + 1);
        vm.warp(1000001);
        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );

        vm.deal((address(account)), 1 ether);
        uint256 prevBalance = recipient.balance;

        userOp.nonce = 1;
        ops[0] = userOp;

        prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, initialChainId);
        assertEq(recipient.balance, prevBalance + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    function test_execute_spenderRole_calldataRestricted() public {
        vm.warp(1000000);

        address recipient = vm.addr(1908568294652903456);


        vm.deal(address(account), 1 ether);

        bytes memory callData = abi.encodeWithSelector(
            BaseAccount.execute.selector,
            recipient,
            0.5 ether,
            bytes("")
        );

        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            callData,
            bytes("")
        );

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(account),
                chainId: 0,
                startTime: 0,
                endTime: 0,
                callData: callData
            })
        );

        bytes memory signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );
        
        // Validate against the local registry
        userOp.signature = signature;
        
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        address bundler = vm.addr(102);
        uint256 prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        // Invalid recipient
        userOp = _getUserOp(
            address(account),
            1,
            abi.encodeWithSelector(
                BaseAccount.execute.selector,
                vm.addr(13756987569847652349856),
                0.1 ether,
                bytes("")
            ),
            bytes("")
        );
        userOp.signature = signature;
        ops[0] = userOp;

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        entryPoint().handleOps(ops, payable(bundler));

        assertEq(recipient.balance, 0.5 ether);
        assertEq(address(account).balance, 0.5 ether - prefund);

        // After the local chain ID changes
        vm.chainId(uint256(initialChainId) + 1);
        vm.warp(1000001);
        userOp.signature = signature;

        vm.deal((address(account)), 1 ether);
        uint256 prevBalance = recipient.balance;

        userOp = _getUserOp(
            address(account),
            1,
            callData,
            bytes("")
        );
        userOp.signature = signature;
        ops[0] = userOp;

        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, initialChainId);
        assertEq(recipient.balance, prevBalance + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    function test_execute_spenderRole_chainIdRestricted() public {
        vm.warp(1000000);

        address recipient = vm.addr(1908568294652903456);


        vm.deal(address(account), 1 ether);

        bytes memory callData = abi.encodeWithSelector(
            BaseAccount.execute.selector,
            recipient,
            0.5 ether,
            bytes("")
        );

        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            callData,
            bytes("")
        );

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(account),
                chainId: uint64(block.chainid),
                startTime: 0,
                endTime: 0,
                callData: callData
            })
        );

        bytes memory signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );
        
        // Validate against the local registry
        userOp.signature = signature;
        
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        address bundler = vm.addr(102);
        uint256 prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertEq(recipient.balance, 0.5 ether);
        assertEq(address(account).balance, 0.5 ether - prefund);

        // After the local chain ID changes
        vm.chainId(uint256(initialChainId) + 1);
        vm.warp(1000001);

        vm.deal((address(account)), 1 ether);
        uint256 prevBalance = recipient.balance;

        userOp.nonce = 1;
        ops[0] = userOp;

        vm.expectRevert();
        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, initialChainId);
        assertEq(recipient.balance, prevBalance);
        assertEq(address(account).balance, 1 ether);
    }

    function test_executeBatch_adminRole() public {
        vm.warp(1000000);

        address recipient1 = vm.addr(1908568294652903456);
        address recipient2 = vm.addr(13756987569847652349856);

        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call(recipient1, 0.5 ether, bytes(""));
        calls[1] = BaseAccount.Call(recipient2, 0.5 ether, bytes(""));

        vm.deal(address(account), 2 ether);

        // Call executeBatch func
        // Only the entry point should call this function
        vm.startPrank(vm.addr(101));
        vm.expectRevert();
        account.executeBatch(calls);
        vm.stopPrank();

        bytes memory callData = abi.encodeWithSelector(
            BaseAccount.executeBatch.selector,
            calls
        );
        
        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            callData,
            bytes("")
        );

        // Validate against the local registry
        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: true,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: bytes("")
            })
        );

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        address bundler = vm.addr(102);
        uint256 prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertEq(recipient1.balance, 0.5 ether);
        assertEq(recipient2.balance, 0.5 ether);
        assertEq(address(account).balance, 1 ether - prefund);

        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: true,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: bytes("")
            })
        );

        // On a different chain than the registry
        vm.chainId(uint256(initialChainId) + 1);
        vm.warp(1000001);

        vm.deal(address(account), 1.5 ether);
        uint256 prevBalance1 = recipient1.balance;
        uint256 prevBalance2 = recipient2.balance;

        userOp.nonce = 1;
        ops[0] = userOp;

        prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, initialChainId);
        assertEq(recipient1.balance, prevBalance1 + 0.5 ether);
        assertEq(recipient2.balance, prevBalance2 + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    function test_executeBatch_spenderRolePermission() public {
        vm.warp(1000000);

        address recipient1 = vm.addr(1908568294652903456);
        address recipient2 = vm.addr(13756987569847652349856);

        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call(recipient1, 0.5 ether, bytes(""));
        calls[1] = BaseAccount.Call(recipient2, 0.5 ether, bytes(""));

        vm.deal(address(account), 2 ether);

        // Call executeBatch func
        // Only the entry point should call this function
        vm.startPrank(vm.addr(101));
        vm.expectRevert();
        account.executeBatch(calls);
        vm.stopPrank();

        bytes memory callData = abi.encodeWithSelector(
            BaseAccount.executeBatch.selector,
            calls
        );
        
        PackedUserOperation memory userOp = _getUserOp(
            address(account),
            0,
            callData,
            bytes("")
        );

        bytes memory permission = abi.encode(
            AccountV08.SignerPermission({
                account: address(account),
                chainId: 0,
                startTime: 0,
                endTime: 0,
                callData: bytes("")
            })
        );

        // Validate against the local registry
        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        address bundler = vm.addr(102);
        uint256 prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertEq(recipient1.balance, 0.5 ether);
        assertEq(recipient2.balance, 0.5 ether);
        assertEq(address(account).balance, 1 ether - prefund);

        userOp.signature = abi.encode(
            AccountV08.HonkSignature({
                proof: MOCK_HONK_PROOF, 
                isOwner: false,
                nullifier: bytes32(0),
                rootsHash: rootsHash,
                permission: permission
            })
        );

        // On a different chain than the registry
        vm.chainId(uint256(initialChainId) + 1);
        vm.warp(1000001);

        vm.deal(address(account), 1.5 ether);
        uint256 prevBalance1 = recipient1.balance;
        uint256 prevBalance2 = recipient2.balance;

        userOp.nonce = 1;
        ops[0] = userOp;

        prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, initialChainId);
        assertEq(recipient1.balance, prevBalance1 + 0.5 ether);
        assertEq(recipient2.balance, prevBalance2 + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    function test_factorySupportsBlindedOwners() public {
        bytes32 blinded = bytes32(uint256(789));
        address predicted = factory.getAddress(address(implementation), blinded, block.chainid, 2);
        address deployed = factory.createAccount(address(implementation), blinded, block.chainid, 2);
        assertEq(deployed, predicted);
        assertEq(AccountV08(payable(deployed)).owner(), blinded);
        assertEq(factory.createAccount(address(implementation), blinded, block.chainid, 2), deployed);
    }

    function test_isValidSignatureRequiresOwner() public view {
        bytes32 hash = keccak256("message");
        assertEq(account.isValidSignature(hash, abi.encode(_signature(false))), bytes4(0));
    }

    function test_permissionSelectorRestrictionAndShortCalldata() public {
        AccountV08.HonkSignature memory signature = _signature(false);
        AccountV08.SignerPermission memory permission = _permission();
        permission.callData = abi.encodePacked(BaseAccount.execute.selector);
        signature.permission = abi.encode(permission);
        bytes memory execute = abi.encodeCall(BaseAccount.execute, (address(1), 1 ether, bytes("")));
        assertEq(_validate(signature, execute), 0);
        assertEq(_validate(signature, hex"12345678"), 1);
        assertEq(_validate(signature, hex"1234"), 1);
        assertEq(_validate(signature, ""), 1);
    }

    function test_nonOwnerRequiresPermissionAndRejectsShortSelector() public {
        AccountV08.HonkSignature memory signature = _signature(false);
        signature.permission = "";
        assertEq(_validate(signature), 1);
        AccountV08.SignerPermission memory permission = _permission();
        permission.callData = hex"1234";
        signature.permission = abi.encode(permission);
        assertEq(_validate(signature, hex"12345678"), 1);
    }

    function test_ownerBypassesPermissionPolicy() public {
        AccountV08.HonkSignature memory signature = _signature(true);
        AccountV08.SignerPermission memory permission = _permission();
        permission.account = makeAddr("other account");
        permission.startTime = type(uint256).max;
        signature.permission = abi.encode(permission);
        assertEq(_validate(signature), 0);
    }

    function test_validateUserOpBindsOwnerAndFullEntryPointHash() public {
        AccountV08.HonkSignature memory signature = _signature(false);
        PackedUserOperation memory op = _getUserOp(address(account), 0, "", "");
        op.signature = abi.encode(signature);
        bytes32 hash = _getUserOpHash(op);
        AuthInputs memory auth = AuthInputs({
            rootsHash: signature.rootsHash,
            account: owner,
            nullifier: signature.nullifier,
            isOwner: false,
            permissionHash: bytes20(keccak256(signature.permission)),
            messageHash: hash
        });
        vm.expectCall(address(authorization), abi.encodeCall(IAccountAuthorization.verifyAuth, (auth, signature.proof)));
        vm.prank(address(entryPoint()));
        assertEq(account.validateUserOp(op, hash, 0), 0);
    }

    function test_isValidSignatureBindsOwnerAndFullHash() public {
        AccountV08.HonkSignature memory signature = _signature(true);
        bytes32 hash = bytes32(type(uint256).max);
        AuthInputs memory auth = AuthInputs({
            rootsHash: signature.rootsHash,
            account: owner,
            nullifier: signature.nullifier,
            isOwner: true,
            permissionHash: bytes20(0),
            messageHash: hash
        });
        vm.expectCall(address(authorization), abi.encodeCall(IAccountAuthorization.verifyAuth, (auth, signature.proof)));
        assertEq(account.isValidSignature(hash, abi.encode(signature)), IERC1271.isValidSignature.selector);
    }

    function test_rejectsUnknownRoots() public {
        AccountV08.HonkSignature memory signature = _signature(true);
        signature.rootsHash = 123;
        assertEq(_validate(signature), 1);
        assertEq(account.isValidSignature(bytes32(0), abi.encode(signature)), bytes4(0));
    }

    function test_rejectsInvalidProof() public {
        vm.mockCall(address(mockVerifier), abi.encodeWithSelector(IVerifier.verify.selector), abi.encode(false));
        assertEq(_validate(_signature(true)), 1);
        assertEq(account.isValidSignature(bytes32(0), abi.encode(_signature(true))), bytes4(0));
    }

    function test_authorizationFailureCannotAuthorize() public {
        vm.mockCallRevert(
            address(authorization), abi.encodeWithSelector(IAccountAuthorization.verifyAuth.selector), "missing entry"
        );
        assertEq(_validate(_signature(true)), 1);
        assertEq(account.isValidSignature(bytes32(0), abi.encode(_signature(true))), bytes4(0));
    }

    function _signature(bool isOwner) internal view returns (AccountV08.HonkSignature memory) {
        return AccountV08.HonkSignature({
            proof: hex"1234",
            rootsHash: rootsHash,
            nullifier: bytes32(uint256(456)),
            isOwner: isOwner,
            permission: isOwner ? bytes("") : abi.encode(_permission())
        });
    }

    function _permission() internal view returns (AccountV08.SignerPermission memory) {
        return
            AccountV08.SignerPermission({account: address(account), chainId: 0, startTime: 0, endTime: 0, callData: ""});
    }

    function _validate(AccountV08.HonkSignature memory signature) internal returns (uint256) {
        return _validate(signature, "");
    }

    function _validate(AccountV08.HonkSignature memory signature, bytes memory callData) internal returns (uint256) {
        PackedUserOperation memory op = _getUserOp(address(account), 0, callData, "");
        op.signature = abi.encode(signature);
        bytes32 hash = _getUserOpHash(op);
        vm.prank(address(entryPoint()));
        return account.validateUserOp(op, hash, 0);
    }
}
