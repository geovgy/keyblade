// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Script, console2} from "forge-std/Script.sol";
import {SafeSingletonDeployer} from "safe-singleton-deployer-sol/src/SafeSingletonDeployer.sol";

import {AccountRegistry} from "../../src/core/AccountRegistry.sol";
import {CrossChainBase} from "../utils/CrossChainBase.sol";

contract DeployRegistry is Script, CrossChainBase {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("DEPLOYER_PRIVATE_KEY");
        bytes32 salt = keccak256(abi.encodePacked("MIST"));
        address crossL2Prover = 0xcDa03d74DEc5B24071D1799899B2e0653C24e5Fa; // Polymer's CrossL2Prover contract on Sepolia testnets

        require(_isSupportedChain(uint64(block.chainid)), "Chain ID is not supported");

        // Compute addresses
        address registry = SafeSingletonDeployer.computeAddress(
            type(AccountRegistry).creationCode,
            abi.encode(
                crossL2Prover
            ),
            salt
        );

        console2.log("\nComputed addresses...\n");
        console2.log("AccountRegistry:", registry);

        // Deploy contracts
        console2.log("\nDeploying contracts...\n");
        address deployedAddress;
        if (registry.code.length == 0) {
            deployedAddress = SafeSingletonDeployer.broadcastDeploy(
                deployerPrivateKey,
                type(AccountRegistry).creationCode,
                abi.encode(
                    crossL2Prover
                ),
                salt
            );
            assert(deployedAddress == registry);

            console2.log("AccountRegistry:", registry, "(deployed)");
        } else {
            console2.log("AccountRegistry:", registry, "(exists)");
        }
    }
}
