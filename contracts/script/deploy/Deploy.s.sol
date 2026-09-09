// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Script, console2} from "forge-std/Script.sol";
import {SafeSingletonDeployer} from "safe-singleton-deployer-sol/src/SafeSingletonDeployer.sol";

import {AccountRegistry} from "../../src/core/AccountRegistry.sol";
import {CrossChainBase} from "../utils/CrossChainBase.sol";
import {VerifierContext, ProofType} from "../../src/core/types/UTXOVerifierRegistryTypes.sol";

import {AccountV08} from "../../src/aa/accounts/AccountV08.sol";
import {AccountFactory} from "../../src/aa/accounts/AccountFactory.sol";
import {StealthAccountV08} from "../../src/aa/accounts/StealthAccountV08.sol";
import {StealthAccountFactory} from "../../src/aa/accounts/StealthAccountFactory.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

contract DeployScript is Script, CrossChainBase {
    address[] internal initialAuthorizers;

    struct Addresses {
        address poseidon2;
        address registry;
        address crossL2Prover;
        address accountImplementation;
        address accountFactory;
        address stealthAccountImplementation;
        address stealthAccountFactory;
    }

    function run() external {
        bytes32 salt = vm.envBytes32("SALT");

        address manager = msg.sender;
        address crossL2Prover = 0x03Fb5bFA4EB2Cba072A477A372bB87880A60fC96; // Polymer's CrossL2Prover contract on Sepolia testnets
        address entryPointV08 = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;

        // Compute addresses
        Addresses memory addresses;
        addresses.crossL2Prover = crossL2Prover;

        addresses.poseidon2 = SafeSingletonDeployer.computeAddress(
            type(Poseidon2Yul_BN254).creationCode,
            salt
        );
        
        addresses.registry = SafeSingletonDeployer.computeAddress(
            type(AccountRegistry).creationCode,
            abi.encode(addresses.poseidon2, addresses.crossL2Prover),
            salt
        );

        addresses.accountImplementation = SafeSingletonDeployer.computeAddress(
            type(AccountV08).creationCode,
            abi.encode(entryPointV08, addresses.registry, block.chainid),
            salt
        );

        addresses.accountFactory = SafeSingletonDeployer.computeAddress(
            type(AccountFactory).creationCode,
            salt
        );

        addresses.stealthAccountImplementation = SafeSingletonDeployer.computeAddress(
            type(StealthAccountV08).creationCode,
            abi.encode(entryPointV08, addresses.registry, uint64(block.chainid)),
            salt
        );

        addresses.stealthAccountFactory = SafeSingletonDeployer.computeAddress(
            type(StealthAccountFactory).creationCode,
            salt
        );

        // Deploy contracts
        console2.log("\nDeploying contracts...\n");
        address deployedAddress;
        if (addresses.poseidon2.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(Poseidon2Yul_BN254).creationCode,
                salt
            );
            assert(deployedAddress == addresses.poseidon2);
            console2.log("Poseidon2:", addresses.poseidon2, "(deployed)");
        } else {
            console2.log("Poseidon2:", addresses.poseidon2, "(exists)");
        }

        if (addresses.registry.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(AccountRegistry).creationCode,
                abi.encode(addresses.poseidon2, addresses.crossL2Prover),
                salt
            );
            assert(deployedAddress == addresses.registry);
            console2.log("AccountRegistry:", addresses.registry, "(deployed)");
        } else {
            console2.log("AccountRegistry:", addresses.registry, "(exists)");
        }

        if (addresses.accountImplementation.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(AccountV08).creationCode,
                abi.encode(entryPointV08, addresses.registry, block.chainid),
                salt
            );    
            assert(deployedAddress == addresses.accountImplementation);
            console2.log("AccountV08:", addresses.accountImplementation, "(deployed)");
        } else {
            console2.log("AccountV08:", addresses.accountImplementation, "(exists)");
        }

        if (addresses.accountFactory.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(AccountFactory).creationCode,
                salt
            );
            assert(deployedAddress == addresses.accountFactory);
            console2.log("AccountFactory:", addresses.accountFactory, "(deployed)");
        } else {
            console2.log("AccountFactory:", addresses.accountFactory, "(exists)");
        }

        if (addresses.stealthAccountImplementation.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(StealthAccountV08).creationCode,
                abi.encode(entryPointV08, addresses.registry, uint64(block.chainid)),
                salt
            );
            assert(deployedAddress == addresses.stealthAccountImplementation);
            console2.log("StealthAccountV08:", addresses.stealthAccountImplementation, "(deployed)");
        } else {
            console2.log("StealthAccountV08:", addresses.stealthAccountImplementation, "(exists)");
        }

        if (addresses.stealthAccountFactory.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(StealthAccountFactory).creationCode,
                salt
            );
            assert(deployedAddress == addresses.stealthAccountFactory);
            console2.log("StealthAccountFactory:", addresses.stealthAccountFactory, "(deployed)");
        } else {
            console2.log("StealthAccountFactory:", addresses.stealthAccountFactory, "(exists)");
        }
    }
}