// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Script, console2} from "forge-std/Script.sol";
import {SafeSingletonDeployer} from "safe-singleton-deployer-sol/src/SafeSingletonDeployer.sol";

import {AccountAuthorization} from "../../src/core/AccountAuthorization.sol";
import {AccountRegistry} from "../../src/core/AccountRegistry.sol";

import {AccountV08} from "../../src/aa/accounts/AccountV08.sol";
import {AccountFactory} from "../../src/aa/accounts/AccountFactory.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

contract DeployScript is Script {
    struct Addresses {
        address poseidon2;
        address registry;
        address accountAuthorization;
        address accountImplementation;
        address accountFactory;
    }

    function run() external {
        bytes32 salt = vm.envBytes32("SALT");

        address registryVerifier = vm.envAddress("REGISTRY_VERIFIER");
        address authVerifier = vm.envAddress("AUTH_VERIFIER");
        address entryPointV08 = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;

        // Compute addresses
        Addresses memory addresses;

        addresses.poseidon2 = SafeSingletonDeployer.computeAddress(type(Poseidon2Yul_BN254).creationCode, salt);

        addresses.registry = SafeSingletonDeployer.computeAddress(
            type(AccountRegistry).creationCode, abi.encode(addresses.poseidon2, registryVerifier), salt
        );

        addresses.accountAuthorization = SafeSingletonDeployer.computeAddress(
            type(AccountAuthorization).creationCode, abi.encode(addresses.registry, authVerifier), salt
        );

        addresses.accountImplementation = SafeSingletonDeployer.computeAddress(
            type(AccountV08).creationCode,
            abi.encode(entryPointV08, addresses.registry, addresses.accountAuthorization),
            salt
        );

        addresses.accountFactory = SafeSingletonDeployer.computeAddress(type(AccountFactory).creationCode, salt);

        // Deploy contracts
        console2.log("\nDeploying contracts...\n");
        address deployedAddress;
        if (addresses.poseidon2.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(type(Poseidon2Yul_BN254).creationCode, salt);
            assert(deployedAddress == addresses.poseidon2);
            console2.log("Poseidon2:", addresses.poseidon2, "(deployed)");
        } else {
            console2.log("Poseidon2:", addresses.poseidon2, "(exists)");
        }

        if (addresses.registry.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(AccountRegistry).creationCode, abi.encode(addresses.poseidon2, registryVerifier), salt
            );
            assert(deployedAddress == addresses.registry);
            console2.log("AccountRegistry:", addresses.registry, "(deployed)");
        } else {
            console2.log("AccountRegistry:", addresses.registry, "(exists)");
        }

        if (addresses.accountAuthorization.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(AccountAuthorization).creationCode, abi.encode(addresses.registry, authVerifier), salt
            );
            assert(deployedAddress == addresses.accountAuthorization);
            console2.log("AccountAuthorization:", addresses.accountAuthorization, "(deployed)");
        } else {
            console2.log("AccountAuthorization:", addresses.accountAuthorization, "(exists)");
        }

        if (addresses.accountImplementation.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(AccountV08).creationCode,
                abi.encode(entryPointV08, addresses.registry, addresses.accountAuthorization),
                salt
            );
            assert(deployedAddress == addresses.accountImplementation);
            console2.log("AccountV08:", addresses.accountImplementation, "(deployed)");
        } else {
            console2.log("AccountV08:", addresses.accountImplementation, "(exists)");
        }

        if (addresses.accountFactory.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(type(AccountFactory).creationCode, salt);
            assert(deployedAddress == addresses.accountFactory);
            console2.log("AccountFactory:", addresses.accountFactory, "(deployed)");
        } else {
            console2.log("AccountFactory:", addresses.accountFactory, "(exists)");
        }
    }
}
