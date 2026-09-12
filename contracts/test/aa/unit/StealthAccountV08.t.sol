// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {PackedUserOperation} from "account-abstraction/core/UserOperationLib.sol";
import {AccountRegistry} from "../../../src/core/AccountRegistry.sol";
import {AccountRole, RegistrySignals, Keystore} from "../../../src/core/types/AccountRegistryTypes.sol";
import {MockCrossL2Prover} from "../../utils/mocks/MockCrossL2Prover.sol";
import {BaseERC4337V08Test} from "../../utils/BaseERC4337V08Test.sol";
import {StealthAccountV08} from "../../../src/aa/accounts/StealthAccountV08.sol";
import {StealthAccountFactory} from "../../../src/aa/accounts/StealthAccountFactory.sol";
import {MockStealthAccountV08} from "../../utils/mocks/MockStealthAccountV08.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {HuffDeployer} from "foundry-huff/HuffDeployer.sol";
import {MockVerifier} from "../../utils/mocks/MockVerifier.sol";
import {IVerifier} from "../../../src/verifiers/interfaces/IVerifier.sol";

contract StealthAccountV08Test is BaseERC4337V08Test {
    address internal implementation;
    StealthAccountFactory internal factory;
    MockStealthAccountV08 internal account;
    AccountRegistry internal registry;

    MockCrossL2Prover internal crossL2Prover;

    uint256 internal dstChainFork;
    string internal dstChainRpcUrl = "https://base-sepolia-rpc.publicnode.com";

    uint64 sourceChainId;
    uint256 ownerHash = 888888888888;

    function setUp() public {
        sourceChainId = uint64(block.chainid);

        // Create contracts
        crossL2Prover = new MockCrossL2Prover();
        // address poseidon2 = address(new Poseidon2Yul());
        address poseidon2 = HuffDeployer.deploy("../lib/poseidon2-evm/src/bn254/huff/Poseidon2");
        MockVerifier mockVerifier = new MockVerifier();
        registry = new AccountRegistry(IPoseidon2(poseidon2), crossL2Prover, IVerifier(address(mockVerifier)), new uint256[](0), new IVerifier[](0));
        factory = new StealthAccountFactory();
        implementation = address(new MockStealthAccountV08(
            address(entryPoint()),
            address(registry),
            sourceChainId
        ));
        account = MockStealthAccountV08(payable(factory.createAccount(
            address(implementation),
            ownerHash,
            keccak256("salt")
        )));

        // Register account in registry
        // _registerAccount(address(account), ACCOUNT_ROOT);

        // Etch entrypoint
        _etchEntryPoint();

        // Persist contracts for destination chain
        vm.makePersistent(address(account));
        vm.makePersistent(address(implementation));
        vm.makePersistent(address(factory));
        vm.makePersistent(address(registry));
        vm.makePersistent(address(crossL2Prover));
        vm.makePersistent(address(entryPoint()));

        // Create fork chain for destination chain
        dstChainFork = vm.createFork(dstChainRpcUrl);
    }

    function test_ownerHash() public view {
        assertEq(account.ownerHash(), ownerHash);
    }

    function test_isValidSignature() public {
        vm.warp(1000000);

        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        bytes32 message = keccak256("Hello World!");

        bytes memory signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.ADMIN),
                permission: bytes("")
            })
        );
        assertEq(
            account.isValidSignature(message, signature),
            IERC1271.isValidSignature.selector
        );

        signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: MOCK_CROSS_L2_PROOF,
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.ADMIN),
                permission: bytes("")
            })
        );

        vm.selectFork(dstChainFork);
        vm.warp(1000001);
        crossL2Prover.setValidateEventReturn(
            uint32(sourceChainId),
            address(registry),
            bytes.concat(
                keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
                bytes32(treeNumber),
                bytes32(registryRoot),
                bytes32(nullifierRoot)
            ),
            abi.encode(sourceChainId, block.timestamp),
            true
        );

        assertNotEq(block.chainid, sourceChainId);
        assertEq(
            account.isValidSignature(message, signature),
            IERC1271.isValidSignature.selector
        );
    }

    function test_validateUserOp_adminRole() public {
        vm.warp(1000000);

        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        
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

        // On same chain as MIST Registry
        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.ADMIN),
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

        // On different chain than source chain
        vm.selectFork(dstChainFork);
        vm.warp(1000001);
        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: MOCK_CROSS_L2_PROOF,
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.ADMIN),
                permission: bytes("")
            })
        );
        crossL2Prover.setValidateEventReturn(
            uint32(sourceChainId),
            address(registry),
            bytes.concat(
                keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
                bytes32(treeNumber),
                bytes32(registryRoot),
                bytes32(nullifierRoot)
            ),
            abi.encode(sourceChainId, block.timestamp),
            true
        );

        assertNotEq(block.chainid, sourceChainId);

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

        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        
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

        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: 0,
                        startTime: 0,
                        endTime: 0,
                        callData: bytes("")
                    })
                )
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
        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        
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

        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(vm.addr(uint256(keccak256("differentAccount")))),
                        chainId: 0,
                        startTime: 0,
                        endTime: 0,
                        callData: bytes("")
                    })
                )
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
        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        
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

        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: permittedChainId,
                        startTime: 0,
                        endTime: 0,
                        callData: bytes("")
                    })
                )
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
        vm.selectFork(dstChainFork);
        vm.warp(1000001);

        crossL2Prover.setValidateEventReturn(
            uint32(sourceChainId),
            address(registry),
            bytes.concat(
                keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
                bytes32(treeNumber),
                bytes32(registryRoot),
                bytes32(nullifierRoot)
            ),
            abi.encode(sourceChainId, block.timestamp),
            true
        );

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
        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        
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

        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: 0,
                        startTime: startTime,
                        endTime: 0,
                        callData: bytes("")
                    })
                )
            })
        );

        vm.prank(address(entryPoint()));
        uint256 validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 1, "startTime is less than block.timestamp");

        vm.warp(startTime);
        vm.prank(address(entryPoint()));
        validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 0, "startTime is greater than block.timestamp");
    }

    function test_validateUserOp_spenderRole_endTimeRestricted() public {
        uint256 endTime = block.timestamp + 1000;
        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        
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

        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: 0,
                        startTime: 0,
                        endTime: endTime,
                        callData: bytes("")
                    })
                )
            })
        );

        vm.prank(address(entryPoint()));
        uint256 validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 0, "endTime is greater than block.timestamp");

        vm.warp(endTime + 1);
        vm.prank(address(entryPoint()));
        validationData = account.validateUserOp(
            userOp,
            userOpHash,
            missingAccountFunds
        );

        assertEq(validationData, 1, "endTime is less than or equal to block.timestamp");
    }

    function test_validateUserOp_spenderRole_callDataRestricted() public {
        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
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
        bytes memory signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: 0,
                        startTime: 0,
                        endTime: 0,
                        callData: callData
                    })
                )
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
        
        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();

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
        
        // On same chain as MIST Registry
        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.ADMIN),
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


        // On different chain than source chain
        vm.selectFork(dstChainFork);
        
        vm.deal((address(account)), 1 ether);
        uint256 prevBalance = recipient.balance;

        vm.warp(1000001);
        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: MOCK_CROSS_L2_PROOF,
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.ADMIN),
                permission: bytes("")
            })
        );
        crossL2Prover.setValidateEventReturn(
            uint32(sourceChainId),
            address(registry),
            bytes.concat(
                keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
                bytes32(treeNumber),
                bytes32(registryRoot),
                bytes32(nullifierRoot)
            ),
            abi.encode(sourceChainId, block.timestamp),
            true
        );

        userOp.nonce = 1;
        ops[0] = userOp;

        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, sourceChainId);
        assertEq(recipient.balance, prevBalance + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    function test_execute_spenderRole_unlimited() public {
        vm.warp(1000000);

        address recipient = vm.addr(1908568294652903456);

        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();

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
        
        // On same chain as MIST Registry
        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: 0,
                        startTime: 0,
                        endTime: 0,
                        callData: bytes("")
                    })
                )
            })
        );
        
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        address bundler = vm.addr(102);
        uint256 prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertEq(recipient.balance, 0.5 ether);
        assertEq(address(account).balance, 0.5 ether - prefund);


        // On different chain than source chain
        vm.selectFork(dstChainFork);
        vm.warp(1000001);
        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: MOCK_CROSS_L2_PROOF,
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: 0,
                        startTime: 0,
                        endTime: 0,
                        callData: bytes("")
                    })
                )
            })
        );
        crossL2Prover.setValidateEventReturn(
            uint32(sourceChainId),
            address(registry),
            bytes.concat(
                keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
                bytes32(treeNumber),
                bytes32(registryRoot),
                bytes32(nullifierRoot)
            ),
            abi.encode(sourceChainId, block.timestamp),
            true
        );

        vm.deal((address(account)), 1 ether);
        uint256 prevBalance = recipient.balance;

        userOp.nonce = 1;
        ops[0] = userOp;

        prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, sourceChainId);
        assertEq(recipient.balance, prevBalance + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    // TODO: Fix this test
    function test_execute_spenderRole_calldataRestricted() public {
        vm.warp(1000000);

        address recipient = vm.addr(1908568294652903456);

        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();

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

        bytes memory signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: 0,
                        startTime: 0,
                        endTime: 0,
                        callData: callData
                    })
                )
            })
        );
        
        // On same chain as MIST Registry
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

        vm.expectRevert();
        entryPoint().handleOps(ops, payable(bundler));

        assertEq(recipient.balance, 0.5 ether);
        assertEq(address(account).balance, 0.5 ether - prefund);

        // On different chain than source chain
        vm.selectFork(dstChainFork);
        vm.warp(1000001);
        userOp.signature = signature;

        crossL2Prover.setValidateEventReturn(
            uint32(sourceChainId),
            address(registry),
            bytes.concat(
                keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
                bytes32(treeNumber),
                bytes32(registryRoot),
                bytes32(nullifierRoot)
            ),
            abi.encode(sourceChainId, block.timestamp),
            true
        );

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

        assertNotEq(block.chainid, sourceChainId);
        assertEq(recipient.balance, prevBalance + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    function test_execute_spenderRole_chainIdRestricted() public {
        vm.warp(1000000);

        address recipient = vm.addr(1908568294652903456);

        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();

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

        bytes memory signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: uint64(block.chainid),
                        startTime: 0,
                        endTime: 0,
                        callData: callData
                    })
                )
            })
        );
        
        // On same chain as MIST Registry
        userOp.signature = signature;
        
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        address bundler = vm.addr(102);
        uint256 prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertEq(recipient.balance, 0.5 ether);
        assertEq(address(account).balance, 0.5 ether - prefund);

        // On different chain than source chain
        vm.selectFork(dstChainFork);
        vm.warp(1000001);

        crossL2Prover.setValidateEventReturn(
            uint32(sourceChainId),
            address(registry),
            bytes.concat(
                keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
                bytes32(treeNumber),
                bytes32(registryRoot),
                bytes32(nullifierRoot)
            ),
            abi.encode(sourceChainId, block.timestamp),
            true
        );

        vm.deal((address(account)), 1 ether);
        uint256 prevBalance = recipient.balance;

        userOp.nonce = 1;
        ops[0] = userOp;

        vm.expectRevert();
        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, sourceChainId);
        assertEq(recipient.balance, prevBalance);
        assertEq(address(account).balance, 1 ether);
    }

    // function test_execute_initCode() public {
    //     uint256 newOwnerHash = 999999999999;
    //     uint256 registryRoot = registry.currentRoot();
    //     uint256 treeNumber = registry.currentTreeNumber();

    //     vm.selectFork(dstChainFork);
    //     vm.warp(1000001);
    //     crossL2Prover.setValidateEventReturn(
    //         uint32(sourceChainId),
    //         address(registry),
    //         bytes.concat(
    //             keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
    //             bytes32(treeNumber),
    //             bytes32(registryRoot),
    //             bytes32(nullifierRoot)
    //         ),
    //         abi.encode(sourceChainId, block.timestamp),
    //         true
    //     );

    //     address saAddress = factory.getAddress(
    //         address(implementation),
    //         newOwnerHash,
    //         keccak256("salt")
    //     );
        
    //     vm.deal((saAddress), 1 ether);
    //     uint256 prevBalance = vm.addr(1).balance;

    //     bytes memory callData = abi.encodeWithSelector(
    //         BaseAccount.execute.selector,
    //         vm.addr(1),
    //         0.5 ether,
    //         bytes("")
    //     );

    //     bytes memory initCode = bytes.concat(
    //         bytes20(address(factory)), 
    //         abi.encodeWithSignature(
    //             "createAccount(address,uint256,bytes32)",
    //             address(implementation),
    //             newOwnerHash,
    //             keccak256("salt")
    //         )
    //     );

    //     PackedUserOperation memory userOp = _getUserOpWithInitCode(
    //         saAddress,
    //         0,
    //         callData,
    //         initCode
    //     );
        
    //     userOp.signature = abi.encode(
    //         MOCK_HONK_PROOF, 
    //         RegistrySignals({
    //             root: registryRoot,
    //             treeNumber: treeNumber,
    //             sourceChainId: sourceChainId,
    //             proof: MOCK_CROSS_L2_PROOF
    //         }),
    //         StealthAccountV08.SignerRole({
    //             role: uint8(AccountRole.ADMIN),
    //             permission: bytes("")
    //         })
    //     );
        
    //     PackedUserOperation[] memory ops = new PackedUserOperation[](1);
    //     ops[0] = userOp;

    //     address bundler = vm.makeAddr("bundler");
    //     entryPoint.handleOps(ops, payable(bundler));

    //     (,uint256 saChainId) = StealthAccountV08(payable(saAddress)).registry();

    //     assertNotEq(saChainId, block.chainid);
    //     assertEq(vm.addr(1).balance, prevBalance + 0.5 ether);
    //     assertEq(address(saAddress).balance, 0.5 ether);
    // }

    function test_executeBatch_adminRole() public {
        vm.warp(1000000);

        address recipient1 = vm.addr(1908568294652903456);
        address recipient2 = vm.addr(13756987569847652349856);

        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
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

        // On same chain as MIST Registry
        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.ADMIN),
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
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: MOCK_CROSS_L2_PROOF,
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.ADMIN),
                permission: bytes("")
            })
        );

        // On different chain than MIST Registry
        vm.selectFork(dstChainFork);
        vm.warp(1000001);
        crossL2Prover.setValidateEventReturn(
            uint32(sourceChainId),
            address(registry),
            bytes.concat(
                keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
                bytes32(treeNumber),
                bytes32(registryRoot),
                bytes32(nullifierRoot)
            ),
            abi.encode(sourceChainId, block.timestamp),
            true
        );

        vm.deal(address(account), 1.5 ether);
        uint256 prevBalance1 = recipient1.balance;
        uint256 prevBalance2 = recipient2.balance;

        userOp.nonce = 1;
        ops[0] = userOp;

        prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, sourceChainId);
        assertEq(recipient1.balance, prevBalance1 + 0.5 ether);
        assertEq(recipient2.balance, prevBalance2 + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    function test_executeBatch_spenderRolePermission() public {
        vm.warp(1000000);

        address recipient1 = vm.addr(1908568294652903456);
        address recipient2 = vm.addr(13756987569847652349856);

        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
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

        // On same chain as MIST Registry
        userOp.signature = abi.encode(
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: bytes(""),
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.SPENDER),
                permission: abi.encode(
                    StealthAccountV08.SignerPermission({
                        account: address(account),
                        chainId: 0,
                        startTime: 0,
                        endTime: 0,
                        callData: bytes("")
                    })
                )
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
            0,
            MOCK_HONK_PROOF, 
            RegistrySignals({
                root: registryRoot,
                treeNumber: treeNumber,
                sourceChainId: sourceChainId,
                proof: MOCK_CROSS_L2_PROOF,
                nullifierRoot: nullifierRoot
            }),
            StealthAccountV08.SignerRole({
                role: uint8(AccountRole.ADMIN),
                permission: bytes("")
            })
        );

        // On different chain than MIST Registry
        vm.selectFork(dstChainFork);
        vm.warp(1000001);
        crossL2Prover.setValidateEventReturn(
            uint32(sourceChainId),
            address(registry),
            bytes.concat(
                keccak256("RootsUpdated(uint256,uint256,uint256,uint256,uint256)"),
                bytes32(treeNumber),
                bytes32(registryRoot),
                bytes32(nullifierRoot)
            ),
            abi.encode(sourceChainId, block.timestamp),
            true
        );

        vm.deal(address(account), 1.5 ether);
        uint256 prevBalance1 = recipient1.balance;
        uint256 prevBalance2 = recipient2.balance;

        userOp.nonce = 1;
        ops[0] = userOp;

        prefund = _getRequiredPrefund(userOp);
        entryPoint().handleOps(ops, payable(bundler));

        assertNotEq(block.chainid, sourceChainId);
        assertEq(recipient1.balance, prevBalance1 + 0.5 ether);
        assertEq(recipient2.balance, prevBalance2 + 0.5 ether);
        assertGe(address(account).balance, 0.5 ether - prefund);
        assertLe(address(account).balance, 0.5 ether);
    }

    // function _registerAccount(address account_, uint256 root_) internal {
    //     vm.prank(account_);
    //     registry.register(root_);
    // }
}
