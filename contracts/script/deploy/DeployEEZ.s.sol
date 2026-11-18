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

interface IEEZDeploymentManager {
    function computeCrossChainProxyAddress(address originalAddress, uint64 originalRollupId)
        external
        view
        returns (address);
    function getOrCreateCrossChainProxy(address originalAddress, uint64 originalRollupId) external returns (address);
}

/// @notice Deterministic deployments on each chain. DeployRollupXViaComposer.ts can
/// route the RollupX phase's exact CREATE2 calls through an L1 EEZ proxy instead.
contract DeployEEZ is Script {
    address public constant ROLLUPX_CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    address public constant MAINNET_CREATE2_DEPLOYER = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;
    // Both factories use the canonical salt || initcode interface and return 20 bytes.
    bytes32 internal constant DEPLOYER_CODEHASH = keccak256(
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
    );

    function checkChain(uint256 expected) public view {
        require(expected != 0 && block.chainid == expected, "EEZ: wrong chain");
    }

    function deploy(bytes memory code, bytes32 salt, address deployer) internal returns (address predicted) {
        require(deployer.code.length > 0, "EEZ: missing CREATE2 deployer");
        require(deployer.codehash == DEPLOYER_CODEHASH, "EEZ: unexpected CREATE2 deployer code");
        predicted = vm.computeCreate2Address(salt, keccak256(code), deployer);
        if (predicted.code.length == 0) {
            vm.broadcast();
            (bool success, bytes memory result) = deployer.call(abi.encodePacked(salt, code));
            require(success, "EEZ: CREATE2 deployment failed");
            require(result.length == 20 && address(bytes20(result)) == predicted, "EEZ: deployment mismatch");
        }
        require(predicted.code.length != 0, "EEZ: missing code");
    }

    function runRollupX() external returns (address registry, address authorization) {
        checkChain(vm.envUint("ROLLUPX_CHAIN_ID"));
        require(block.chainid != 1, "EEZ: RollupX cannot be mainnet");
        bytes32 salt = vm.envBytes32("SALT");
        address poseidon = deploy(type(Poseidon2Yul_BN254).creationCode, salt, ROLLUPX_CREATE2_DEPLOYER);
        address registryVerifier = deploy(type(RegistrySetVerifier).creationCode, salt, ROLLUPX_CREATE2_DEPLOYER);
        address authVerifier = deploy(type(AccountSignatureHonkVerifier).creationCode, salt, ROLLUPX_CREATE2_DEPLOYER);
        registry = deploy(
            abi.encodePacked(type(AccountRegistry).creationCode, abi.encode(poseidon, registryVerifier)),
            salt,
            ROLLUPX_CREATE2_DEPLOYER
        );
        authorization = deploy(
            abi.encodePacked(type(AccountAuthorization).creationCode, abi.encode(registry, authVerifier)),
            salt,
            ROLLUPX_CREATE2_DEPLOYER
        );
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
            abi.encodePacked(type(AccountV08).creationCode, abi.encode(entryPoint, registryProxy, authProxy)),
            salt,
            MAINNET_CREATE2_DEPLOYER
        );
        require(address(AccountV08(payable(implementation)).verifier()) == authProxy, "EEZ: wrong verifier");
        factory = deploy(type(AccountFactory).creationCode, salt, MAINNET_CREATE2_DEPLOYER);
        bundlerSimulation = deploy(
            abi.encodePacked(type(EEZBundlerSimulation).creationCode, abi.encode(entryPoint)),
            salt,
            MAINNET_CREATE2_DEPLOYER
        );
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
