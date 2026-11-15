// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {AccountRegistry} from "../../src/core/AccountRegistry.sol";
import {AccountAuthorization} from "../../src/core/AccountAuthorization.sol";
import {AccountV08} from "../../src/aa/accounts/AccountV08.sol";
import {AccountFactory} from "../../src/aa/accounts/AccountFactory.sol";
import {EEZBundlerSimulation} from "../../src/aa/simulation/EEZBundlerSimulation.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {HonkVerifier as RegistryVerifier} from "../../src/verifiers/RegistrySetHonkVerifier.sol";
import {HonkVerifier as AuthVerifier} from "../../src/verifiers/AccountSignatureHonkVerifier.sol";
import {IEEZDeploymentManager} from "./DeployEEZ.s.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {IVerifier} from "../../src/verifiers/interfaces/IVerifier.sol";
import {IAccountRegistry} from "../../src/core/interfaces/IAccountRegistry.sol";

/// @notice Fresh CREATE deployments for private networks and public testnets.
/// No Safe singleton factory is needed. Rerunning creates a new deployment.
contract DeployTestnet is Script {
    function checkChain(uint256 expected) public view {
        require(expected != 0 && block.chainid == expected, "Testnet: wrong chain");
        require(block.chainid != 1, "Testnet: mainnet disabled");
    }

    function registryContracts() internal returns (address registry, address authorization) {
        address poseidon = address(new Poseidon2Yul_BN254());
        address registryVerifier = address(new RegistryVerifier());
        address authVerifier = address(new AuthVerifier());
        registry = address(new AccountRegistry(IPoseidon2(poseidon), IVerifier(registryVerifier)));
        authorization = address(new AccountAuthorization(IAccountRegistry(registry), IVerifier(authVerifier)));
        console2.log("ROLLUPX_REGISTRY", registry);
        console2.log("ROLLUPX_AUTHORIZATION", authorization);
    }

    function executionContracts(address ep, address registry, address verifier)
        internal
        returns (address implementation, address factory, address simulation)
    {
        // registry() is source-chain metadata, checked by the browser. Authorization
        // alone goes through the EEZ proxy on a split deployment.
        implementation = address(new AccountV08(ep, registry, verifier));
        factory = address(new AccountFactory());
        simulation = address(new EEZBundlerSimulation(ep));
        console2.log("ENTRYPOINT_V08", ep);
        console2.log("AccountV08", implementation);
        console2.log("AccountFactory", factory);
        console2.log("Authorization", verifier);
        console2.log("EEZBundlerSimulation", simulation);
    }

    function runRollupX() external returns (address registry, address authorization) {
        checkChain(vm.envUint("ROLLUPX_CHAIN_ID"));
        vm.startBroadcast();
        (registry, authorization) = registryContracts();
        vm.stopBroadcast();
    }

    function runExecution() external returns (address implementation, address factory, address simulation) {
        checkChain(vm.envUint("EXECUTION_CHAIN_ID"));
        require(vm.envUint("ROLLUPX_CHAIN_ID") != block.chainid, "Testnet: distinct chains required");
        address manager = vm.envAddress("EEZ_EXECUTION_MANAGER");
        address registry = vm.envAddress("ROLLUPX_REGISTRY");
        address authorization = vm.envAddress("ROLLUPX_AUTHORIZATION");
        uint256 id = vm.envUint("ROLLUPX_PROTOCOL_ID");
        require(id > 0 && id <= type(uint64).max, "Testnet: invalid protocol ID");
        require(
            manager.code.length > 0 && registry != address(0) && authorization != address(0),
            "Testnet: invalid configuration"
        );
        address ep = vm.envAddress("ENTRYPOINT_V08");
        require(ep.code.length > 0, "Testnet: missing EntryPoint");
        address predicted = IEEZDeploymentManager(manager).computeCrossChainProxyAddress(authorization, uint64(id));
        vm.startBroadcast();
        address proxy = IEEZDeploymentManager(manager).getOrCreateCrossChainProxy(authorization, uint64(id));
        require(proxy == predicted && proxy.code.length > 0, "Testnet: invalid proxy");
        (implementation, factory, simulation) = executionContracts(ep, registry, proxy);
        vm.stopBroadcast();
    }

    /// @notice Bootstrap EntryPoint on a fresh private L1, or an unsupported testnet.
    function runEntryPoint() external returns (address ep) {
        checkChain(vm.envUint("EXECUTION_CHAIN_ID"));
        vm.startBroadcast();
        ep = address(new EntryPoint());
        vm.stopBroadcast();
        console2.log("ENTRYPOINT_V08", ep);
    }

    /// @notice Single-chain demo with real Honk verifiers; does not exercise EEZ.
    function runLocal()
        external
        returns (
            address registry,
            address authorization,
            address ep,
            address implementation,
            address factory,
            address simulation
        )
    {
        require(block.chainid == 31337, "Testnet: local chain 31337 required");
        vm.startBroadcast();
        (registry, authorization) = registryContracts();
        ep = address(new EntryPoint());
        (implementation, factory, simulation) = executionContracts(ep, registry, authorization);
        vm.stopBroadcast();
    }
}
