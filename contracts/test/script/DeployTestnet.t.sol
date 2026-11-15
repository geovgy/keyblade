// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;
import {Test} from "forge-std/Test.sol";
import {DeployTestnet} from "../../script/deploy/DeployTestnet.s.sol";
import {MockEEZManager} from "./DeployEEZ.t.sol";
import {AccountV08} from "../../src/aa/accounts/AccountV08.sol";
import {AccountAuthorization} from "../../src/core/AccountAuthorization.sol";
import {IAccountRegistry} from "../../src/core/interfaces/IAccountRegistry.sol";
import {EEZBundlerSimulation} from "../../src/aa/simulation/EEZBundlerSimulation.sol";

contract DeployTestnetTest is Test {
    DeployTestnet deployment;

    function setUp() public {
        deployment = new DeployTestnet();
    }

    function testLocalDeploysRealDependenciesAndMatchingMetadata() public {
        vm.chainId(31337);
        (address registry, address auth, address ep, address impl, address factory, address helper) =
            deployment.runLocal();
        assertEq(address(AccountAuthorization(auth).registry()), registry);
        assertGt(address(AccountAuthorization(auth).verifier()).code.length, 0);
        assertEq(address(AccountV08(payable(impl)).verifier()), auth);
        assertEq(address(AccountV08(payable(impl)).entryPoint()), ep);
        (IAccountRegistry metadata,) = AccountV08(payable(impl)).registry();
        assertEq(address(metadata), registry);
        assertEq(address(EEZBundlerSimulation(payable(helper)).canonicalEntryPoint()), ep);
        assertGt(factory.code.length, 0);
    }

    function testSplitTestnetUsesProxyAndSourceRegistryMetadata() public {
        vm.chainId(10201);
        vm.setEnv("ROLLUPX_CHAIN_ID", "10201");
        (address registry, address auth) = deployment.runRollupX();
        vm.chainId(10200);
        vm.setEnv("EXECUTION_CHAIN_ID", "10200");
        address ep = deployment.runEntryPoint();
        MockEEZManager manager = new MockEEZManager();
        vm.setEnv("EEZ_EXECUTION_MANAGER", vm.toString(address(manager)));
        vm.setEnv("ROLLUPX_REGISTRY", vm.toString(registry));
        vm.setEnv("ROLLUPX_AUTHORIZATION", vm.toString(auth));
        vm.setEnv("ENTRYPOINT_V08", vm.toString(ep));
        vm.setEnv("ROLLUPX_PROTOCOL_ID", "7");
        (address impl,,) = deployment.runExecution();
        assertEq(address(AccountV08(payable(impl)).verifier()), manager.computeCrossChainProxyAddress(auth, 7));
        (IAccountRegistry metadata,) = AccountV08(payable(impl)).registry();
        assertEq(address(metadata), registry);
    }

    function testRejectsWrongChain() public {
        vm.chainId(31338);
        vm.expectRevert("Testnet: local chain 31337 required");
        deployment.runLocal();
        vm.expectRevert("Testnet: wrong chain");
        deployment.checkChain(10200);
    }

    function testRejectsMainnet() public {
        vm.chainId(1);
        vm.expectRevert("Testnet: mainnet disabled");
        deployment.checkChain(1);
    }
}
