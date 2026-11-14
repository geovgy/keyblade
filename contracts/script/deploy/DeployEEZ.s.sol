// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Script, console2} from "forge-std/Script.sol";
import {AccountAuthorization} from "../../src/core/AccountAuthorization.sol";
import {AccountRegistry} from "../../src/core/AccountRegistry.sol";
import {AccountV08} from "../../src/aa/accounts/AccountV08.sol";
import {AccountFactory} from "../../src/aa/accounts/AccountFactory.sol";
import {EEZBundlerSimulation} from "../../src/aa/simulation/EEZBundlerSimulation.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {IVerifier} from "../../src/verifiers/interfaces/IVerifier.sol";
import {HonkVerifier as RegistrySetVerifier} from "../../src/verifiers/RegistrySetHonkVerifier.sol";
import {HonkVerifier as AccountSignatureHonkVerifier} from "../../src/verifiers/AccountSignatureHonkVerifier.sol";
import {SafeSingletonDeployer} from "safe-singleton-deployer-sol/src/SafeSingletonDeployer.sol";

interface IEEZDeploymentManager {
    function computeCrossChainProxyAddress(address originalAddress, uint64 originalRollupId)
        external
        view
        returns (address);
    function getOrCreateCrossChainProxy(address originalAddress, uint64 originalRollupId) external returns (address);
}

/// @notice Run each phase on its own RPC. No remote CREATE2 or composer deployment is assumed.
contract DeployEEZ is Script {
    function checkChain(uint256 expected) public view {
        require(expected != 0 && block.chainid == expected, "EEZ: wrong chain");
    }

    function deploy(bytes memory code, bytes32 salt) internal returns (address predicted) {
        require(
            SafeSingletonDeployer.SAFE_SINGLETON_FACTORY.code.length > 0, "EEZ: bootstrap Safe singleton factory first"
        );
        predicted = SafeSingletonDeployer.computeAddress(code, salt);
        if (predicted.code.length == 0) {
            require(SafeSingletonDeployer.broadcastDeploy(code, salt) == predicted, "EEZ: deployment mismatch");
        }
        require(predicted.code.length != 0, "EEZ: missing code");
    }

    function runRollupX() external returns (address registry, address authorization) {
        checkChain(vm.envUint("ROLLUPX_CHAIN_ID"));
        require(block.chainid != 1, "EEZ: RollupX cannot be mainnet");
        bytes32 salt = vm.envBytes32("SALT");
        address poseidon = deploy(type(Poseidon2Yul_BN254).creationCode, salt);
        address registryVerifier = deploy(type(RegistrySetVerifier).creationCode, salt);
        address authVerifier = deploy(type(AccountSignatureHonkVerifier).creationCode, salt);
        registry =
            deploy(abi.encodePacked(type(AccountRegistry).creationCode, abi.encode(poseidon, registryVerifier)), salt);
        authorization =
            deploy(abi.encodePacked(type(AccountAuthorization).creationCode, abi.encode(registry, authVerifier)), salt);
        console2.log("ROLLUPX_REGISTRY", registry);
        console2.log("ROLLUPX_AUTHORIZATION", authorization);
    }

    function runMainnet() external returns (address implementation, address factory, address bundlerSimulation) {
        checkChain(1);
        address manager = vm.envAddress("EEZ_MAINNET_MANAGER");
        address remoteRegistry = vm.envAddress("ROLLUPX_REGISTRY");
        address remoteAuth = vm.envAddress("ROLLUPX_AUTHORIZATION");
        uint256 id = vm.envUint("ROLLUPX_PROTOCOL_ID");
        require(id > 0 && id <= type(uint64).max, "EEZ: invalid protocol ID");
        require(
            manager.code.length > 0 && remoteRegistry != address(0) && remoteAuth != address(0),
            "EEZ: invalid configuration"
        );
        address entryPoint = vm.envAddress("ENTRYPOINT_V08");
        require(entryPoint.code.length > 0, "EEZ: missing EntryPoint");
        address registryProxy = proxy(manager, remoteRegistry, uint64(id));
        address authProxy = proxy(manager, remoteAuth, uint64(id));
        bytes32 salt = vm.envBytes32("SALT");
        implementation = deploy(
            abi.encodePacked(type(AccountV08).creationCode, abi.encode(entryPoint, registryProxy, authProxy)), salt
        );
        require(address(AccountV08(payable(implementation)).verifier()) == authProxy, "EEZ: wrong verifier");
        factory = deploy(type(AccountFactory).creationCode, salt);
        bundlerSimulation =
            deploy(abi.encodePacked(type(EEZBundlerSimulation).creationCode, abi.encode(entryPoint)), salt);
        console2.log("AccountV08", implementation);
        console2.log("AccountFactory", factory);
        console2.log("Authorization proxy", authProxy);
        console2.log("EEZBundlerSimulation", bundlerSimulation);
    }

    function proxy(address manager, address remote, uint64 id) internal returns (address predicted) {
        predicted = IEEZDeploymentManager(manager).computeCrossChainProxyAddress(remote, id);
        vm.startBroadcast();
        address actual = IEEZDeploymentManager(manager).getOrCreateCrossChainProxy(remote, id);
        vm.stopBroadcast();
        require(actual == predicted && actual.code.length > 0, "EEZ: invalid proxy");
    }
}
