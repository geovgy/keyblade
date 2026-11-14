// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Script, console2} from "forge-std/Script.sol";
import {SafeSingletonDeployer} from "safe-singleton-deployer-sol/src/SafeSingletonDeployer.sol";

import {AccountRegistry} from "../../src/core/AccountRegistry.sol";

contract DeployRegistry is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("DEPLOYER_PRIVATE_KEY");
        bytes32 salt = keccak256(abi.encodePacked("KEYBLADE"));
        address poseidon2 = vm.envAddress("POSEIDON2");
        address verifier = vm.envAddress("REGISTRY_VERIFIER");

        // Compute addresses
        address registry = SafeSingletonDeployer.computeAddress(
            type(AccountRegistry).creationCode, abi.encode(poseidon2, verifier), salt
        );

        console2.log("\nComputed addresses...\n");
        console2.log("AccountRegistry:", registry);

        // Deploy contracts
        console2.log("\nDeploying contracts...\n");
        address deployedAddress;
        if (registry.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                deployerPrivateKey, type(AccountRegistry).creationCode, abi.encode(poseidon2, verifier), salt
            );
            assert(deployedAddress == registry);

            console2.log("AccountRegistry:", registry, "(deployed)");
        } else {
            console2.log("AccountRegistry:", registry, "(exists)");
        }
    }
}
