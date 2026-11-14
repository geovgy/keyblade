// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Script, console2} from "forge-std/Script.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {AccountAuthorization} from "../../src/core/AccountAuthorization.sol";
import {AccountRegistry} from "../../src/core/AccountRegistry.sol";
import {AccountV08} from "../../src/aa/accounts/AccountV08.sol";
import {AccountFactory} from "../../src/aa/accounts/AccountFactory.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {IVerifier} from "../../src/verifiers/interfaces/IVerifier.sol";
import {HonkVerifier as RegistrySetVerifier} from "../../src/verifiers/RegistrySetHonkVerifier.sol";
import {HonkVerifier as AccountSignatureHonkVerifier} from "../../src/verifiers/AccountSignatureHonkVerifier.sol";
import {SafeSingletonDeployer} from "safe-singleton-deployer-sol/src/SafeSingletonDeployer.sol";

contract DeployScript is Script {
    struct Addresses {
        address poseidon2;
        address registry;
        address registryVerifier;
        address accountSignatureVerifier;
        address accountAuthorization;
        address accountImplementation;
        address accountFactory;
    }

    function run() external {
        bytes32 salt = vm.envBytes32("SALT");

        address entryPointV08 = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;

        // Compute addresses
        Addresses memory addresses;

        addresses.registryVerifier = SafeSingletonDeployer.computeAddress(type(RegistrySetVerifier).creationCode, salt);

        addresses.poseidon2 = SafeSingletonDeployer.computeAddress(type(Poseidon2Yul_BN254).creationCode, salt);

        addresses.accountSignatureVerifier =
            SafeSingletonDeployer.computeAddress(type(AccountSignatureHonkVerifier).creationCode, salt);

        addresses.registry = SafeSingletonDeployer.computeAddress(
            type(AccountRegistry).creationCode,
            abi.encode(addresses.poseidon2, IVerifier(addresses.registryVerifier)),
            salt
        );

        addresses.accountAuthorization = SafeSingletonDeployer.computeAddress(
            type(AccountAuthorization).creationCode,
            abi.encode(addresses.registry, addresses.accountSignatureVerifier),
            salt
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

        if (addresses.registryVerifier.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(type(RegistrySetVerifier).creationCode, salt);
            assert(deployedAddress == addresses.registryVerifier);
            console2.log("RegistrySetVerifier:", addresses.registryVerifier, "(deployed)");
        } else {
            console2.log("RegistrySetVerifier:", addresses.registryVerifier, "(exists)");
        }

        if (addresses.accountSignatureVerifier.code.length == 0) {
            deployedAddress =
                SafeSingletonDeployer.broadcastDeploy(type(AccountSignatureHonkVerifier).creationCode, salt);
            assert(deployedAddress == addresses.accountSignatureVerifier);
            console2.log("AccountSignatureHonkVerifier:", addresses.accountSignatureVerifier, "(deployed)");
        } else {
            console2.log("AccountSignatureHonkVerifier:", addresses.accountSignatureVerifier, "(exists)");
        }

        if (addresses.registry.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(AccountRegistry).creationCode,
                abi.encode(addresses.poseidon2, IVerifier(addresses.registryVerifier)),
                salt
            );
            assert(deployedAddress == addresses.registry);
            console2.log("AccountRegistry:", addresses.registry, "(deployed)");
        } else {
            console2.log("AccountRegistry:", addresses.registry, "(exists)");
        }

        if (addresses.accountAuthorization.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                type(AccountAuthorization).creationCode,
                abi.encode(addresses.registry, addresses.accountSignatureVerifier),
                salt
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
