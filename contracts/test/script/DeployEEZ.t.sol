// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;
import {Test} from "forge-std/Test.sol";
import {DeployEEZ} from "../../script/deploy/DeployEEZ.s.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {AccountV08} from "../../src/aa/accounts/AccountV08.sol";
import {AccountAuthorization} from "../../src/core/AccountAuthorization.sol";
import {AccountRegistry} from "../../src/core/AccountRegistry.sol";
import {IAccountRegistry} from "../../src/core/interfaces/IAccountRegistry.sol";
import {EEZBundlerSimulation} from "../../src/aa/simulation/EEZBundlerSimulation.sol";

contract MockSingleton {
    fallback() external {
        assembly {
            let size := sub(calldatasize(), 32)
            calldatacopy(0, 32, size)
            let deployed := create2(0, 0, size, calldataload(0))
            if iszero(deployed) { revert(0, 0) }
            mstore(0, deployed)
            return(12, 20)
        }
    }
}

contract MockRemoteProxy {
    address public immutable originalAddress;
    uint64 public immutable originalRollupId;

    constructor(address original, uint64 id) {
        originalAddress = original;
        originalRollupId = id;
    }
}

contract MockEEZManager {
    uint256 public creations;

    function computeCrossChainProxyAddress(address original, uint64 id) public view returns (address) {
        bytes32 salt = keccak256(abi.encode(original, id));
        bytes32 hash = keccak256(abi.encodePacked(type(MockRemoteProxy).creationCode, abi.encode(original, id)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, hash)))));
    }

    function getOrCreateCrossChainProxy(address original, uint64 id) external returns (address predicted) {
        predicted = computeCrossChainProxyAddress(original, id);
        if (predicted.code.length == 0) {
            require(address(new MockRemoteProxy{salt: keccak256(abi.encode(original, id))}(original, id)) == predicted);
            creations++;
        }
    }
}

contract DeployEEZTest is Test {
    address constant SINGLETON = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;
    DeployEEZ deployment;
    MockEEZManager manager;
    EntryPoint ep;

    function setUp() public {
        vm.chainId(1);
        vm.etch(SINGLETON, address(new MockSingleton()).code);
        deployment = new DeployEEZ();
        manager = new MockEEZManager();
        ep = new EntryPoint();
        vm.setEnv("SALT", vm.toString(bytes32(uint256(123))));
        vm.setEnv("EEZ_MAINNET_MANAGER", vm.toString(address(manager)));
        vm.setEnv("ROLLUPX_REGISTRY", vm.toString(address(0x1234)));
        vm.setEnv("ROLLUPX_AUTHORIZATION", vm.toString(address(0x5678)));
        vm.setEnv("ROLLUPX_PROTOCOL_ID", "7");
        vm.setEnv("ENTRYPOINT_V08", vm.toString(address(ep)));
        vm.setEnv("ROLLUPX_CHAIN_ID", "31337");
    }

    function testMainnetDeploymentAndRerun() public {
        vm.setEnv("ROLLUPX_PROTOCOL_ID", "7");
        vm.setEnv("ENTRYPOINT_V08", vm.toString(address(ep)));
        (address impl, address factory, address helper) = deployment.runMainnet();
        address authProxy = manager.computeCrossChainProxyAddress(address(0x5678), 7);
        address registryProxy = manager.computeCrossChainProxyAddress(address(0x1234), 7);
        assertEq(address(AccountV08(payable(impl)).verifier()), authProxy);
        assertEq(address(AccountV08(payable(impl)).entryPoint()), address(ep));
        (IAccountRegistry registry,) = AccountV08(payable(impl)).registry();
        assertEq(address(registry), registryProxy);
        assertEq(MockRemoteProxy(authProxy).originalAddress(), address(0x5678));
        assertEq(MockRemoteProxy(authProxy).originalRollupId(), 7);
        assertEq(MockRemoteProxy(registryProxy).originalAddress(), address(0x1234));
        assertEq(MockRemoteProxy(registryProxy).originalRollupId(), 7);
        assertEq(address(EEZBundlerSimulation(payable(helper)).canonicalEntryPoint()), address(ep));
        assertEq(address(EEZBundlerSimulation(payable(helper)).senderCreator()), address(ep.senderCreator()));
        assertGt(factory.code.length, 0);
        (address impl2, address factory2, address helper2) = deployment.runMainnet();
        assertEq(impl, impl2);
        assertEq(factory, factory2);
        assertEq(helper, helper2);
        assertEq(manager.creations(), 2);
    }

    function testRollupXDeploymentAndRerun() public {
        vm.setEnv("ROLLUPX_CHAIN_ID", "31337");
        vm.chainId(31337);
        (address registry, address auth) = deployment.runRollupX();
        assertEq(address(AccountAuthorization(auth).registry()), registry);
        assertGt(address(AccountAuthorization(auth).verifier()).code.length, 0);
        assertGt(address(AccountRegistry(registry).poseidon2()).code.length, 0);
        assertGt(address(AccountRegistry(registry).verifier()).code.length, 0);
        (address registry2, address auth2) = deployment.runRollupX();
        assertEq(registry, registry2);
        assertEq(auth, auth2);
    }

    function testMissingSingleton() public {
        vm.setEnv("ROLLUPX_CHAIN_ID", "31337");
        vm.chainId(31337);
        vm.etch(SINGLETON, hex"");
        vm.expectRevert("EEZ: bootstrap Safe singleton factory first");
        deployment.runRollupX();
    }

    function testWrongChain() public {
        vm.chainId(31337);
        vm.expectRevert("EEZ: wrong chain");
        deployment.runMainnet();
    }

    function testZeroProtocolId() public {
        vm.setEnv("ROLLUPX_PROTOCOL_ID", "0");
        vm.expectRevert("EEZ: invalid protocol ID");
        deployment.runMainnet();
    }

    function testOverflowProtocolId() public {
        vm.setEnv("ROLLUPX_PROTOCOL_ID", "18446744073709551616");
        vm.expectRevert("EEZ: invalid protocol ID");
        deployment.runMainnet();
    }

    function testMissingEntryPoint() public {
        vm.setEnv("ROLLUPX_PROTOCOL_ID", "7");
        vm.setEnv("ENTRYPOINT_V08", vm.toString(address(0xdead)));
        vm.expectRevert("EEZ: missing EntryPoint");
        deployment.runMainnet();
    }

    function testRollupXRejectsMainnet() public {
        vm.setEnv("ROLLUPX_CHAIN_ID", "1");
        vm.expectRevert("EEZ: RollupX cannot be mainnet");
        deployment.runRollupX();
    }

    function testCodeWithoutEntryPointInterfaceRejected() public {
        vm.setEnv("ROLLUPX_PROTOCOL_ID", "7");
        vm.setEnv("ENTRYPOINT_V08", vm.toString(address(manager)));
        vm.expectRevert();
        deployment.runMainnet();
    }
}
