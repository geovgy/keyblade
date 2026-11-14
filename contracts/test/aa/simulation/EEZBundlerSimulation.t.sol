// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IPaymaster} from "account-abstraction/interfaces/IPaymaster.sol";
import {IAccountExecute} from "account-abstraction/interfaces/IAccountExecute.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {EEZBundlerSimulation} from "../../../src/aa/simulation/EEZBundlerSimulation.sol";
import {Static} from "../../utils/libraries/Static.sol";

contract SimulationAccount is BaseAccount, IAccountExecute {
    IEntryPoint private immutable ep;
    address private immutable owner;
    uint256 public writes;
    bool public failExecution;
    error ExecutionFailed();

    constructor(IEntryPoint ep_, address owner_) {
        ep = ep_;
        owner = owner_;
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return ep;
    }

    function setFail(bool fail) external {
        failExecution = fail;
    }

    fallback() external {
        revert ExecutionFailed();
    }

    function run() external {
        require(msg.sender == address(ep), "caller");
        if (failExecution) revert ExecutionFailed();
        ++writes;
    }

    function executeUserOp(PackedUserOperation calldata op, bytes32 hash) external {
        require(msg.sender == address(ep), "caller");
        require(hash == ep.getUserOpHash(op), "hash");
        ++writes;
    }

    function _validateSignature(PackedUserOperation calldata op, bytes32 hash) internal override returns (uint256) {
        // Check canonical caller and canonical EIP712 hash even for a stub.
        require(msg.sender == address(ep), "caller");
        require(hash == ep.getUserOpHash(op), "hash");
        ++writes;
        if (op.signature.length != 96) return 1;
        (bytes32 r, bytes32 s, uint8 v) = abi.decode(op.signature, (bytes32, bytes32, uint8));
        return ecrecover(hash, v, r, s) == owner ? 0 : 1;
    }
}

contract SimulationFactory {
    function create(address ep, address owner, bytes32 salt) external returns (address) {
        return address(new SimulationAccount{salt: salt}(IEntryPoint(ep), owner));
    }

    function predicted(address ep, address owner, bytes32 salt) external view returns (address) {
        bytes32 initHash = keccak256(abi.encodePacked(type(SimulationAccount).creationCode, abi.encode(ep, owner)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initHash)))));
    }
}

contract SimulationPaymaster is IPaymaster {
    address immutable ep;
    uint256 public writes;
    bool public failPostOp;

    constructor(address ep_) {
        ep = ep_;
    }

    function setFail(bool fail) external {
        failPostOp = fail;
    }

    function validatePaymasterUserOp(PackedUserOperation calldata, bytes32, uint256)
        external
        returns (bytes memory, uint256)
    {
        require(msg.sender == ep, "caller");
        ++writes;
        return (hex"1234", 1); // Stub paymaster signature failure is estimation-only.
    }

    function postOp(PostOpMode mode, bytes calldata context, uint256, uint256) external {
        require(msg.sender == ep, "caller");
        require(mode == PostOpMode.opSucceeded && keccak256(context) == keccak256(hex"1234"), "context");
        require(!failPostOp, "postOp failed");
        ++writes;
    }
}

contract EEZBundlerSimulationTest is Test {
    EntryPoint ep;
    EEZBundlerSimulation helper;
    SimulationAccount account;
    uint256 constant KEY = 123;
    address bundler = address(0xB0B);

    function setUp() public {
        ep = new EntryPoint();
        helper = new EEZBundlerSimulation(address(ep));
        account = new SimulationAccount(IEntryPoint(address(ep)), vm.addr(KEY));
        ep.depositTo{value: 1 ether}(address(account));
    }

    function operation() internal view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.callData = abi.encodeCall(account.run, ());
        op.accountGasLimits = bytes32((uint256(500_000) << 128) | 100_000);
        op.gasFees = bytes32((uint256(1) << 128) | 1);
        op.preVerificationGas = 50_000;
        op.signature = hex"00";
    }

    function test_stubExecutesAtCanonicalContextAndRollsBack() public {
        PackedUserOperation memory op = operation();
        uint256 deposit = ep.balanceOf(address(account));
        vm.prank(bundler);
        helper.probe(op, EEZBundlerSimulation.Phase.Execution);
        assertEq(account.writes(), 0);
        assertEq(ep.getNonce(address(account), 0), 0);
        assertEq(ep.balanceOf(address(account)), deposit);
        helper.probe(op, EEZBundlerSimulation.Phase.Execution);
    }

    function test_validationOnlySkipsExecutionButFullProbeBubblesFailure() public {
        account.setFail(true);
        helper.probe(operation(), EEZBundlerSimulation.Phase.Validation);
        vm.expectRevert(SimulationAccount.ExecutionFailed.selector);
        helper.probe(operation(), EEZBundlerSimulation.Phase.Execution);
        assertEq(account.writes(), 0);
        assertEq(ep.getNonce(address(account), 0), 0);
    }

    function test_specialExecuteUserOpSelector() public {
        PackedUserOperation memory op = operation();
        op.callData = abi.encodePacked(IAccountExecute.executeUserOp.selector);
        helper.probe(op, EEZBundlerSimulation.Phase.Execution);
        assertEq(account.writes(), 0);
    }

    function test_directSimulationRejected() public {
        vm.expectRevert(EEZBundlerSimulation.OnlyCanonicalContext.selector);
        helper.simulate(operation(), EEZBundlerSimulation.Phase.Execution);
    }

    function test_realHandleOpsStillRejectsStub() public {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = operation();
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        vm.prank(bundler, bundler);
        ep.handleOps(ops, payable(bundler));
        assertEq(account.writes(), 0);
    }

    function test_realSignedHandleOpsCommitsAfterProbeRollback() public {
        PackedUserOperation memory op = operation();
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(KEY, ep.getUserOpHash(op));
        op.signature = abi.encode(r, s, v);
        helper.probe(op, EEZBundlerSimulation.Phase.Execution);
        assertEq(account.writes(), 0);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, payable(bundler));
        assertEq(account.writes(), 2);
        assertEq(ep.getNonce(address(account), 0), 1);
    }

    function test_paymasterPostOpRunsAndRollsBackAndFailureIsStrict() public {
        SimulationPaymaster paymaster = new SimulationPaymaster(address(ep));
        ep.depositTo{value: 1 ether}(address(paymaster));
        PackedUserOperation memory op = operation();
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(200_000), uint128(100_000));
        helper.probe(op, EEZBundlerSimulation.Phase.Execution);
        assertEq(paymaster.writes(), 0);
        assertEq(ep.balanceOf(address(paymaster)), 1 ether);
        assertEq(account.writes(), 0);
        paymaster.setFail(true);
        helper.probe(op, EEZBundlerSimulation.Phase.Validation);
        vm.expectPartialRevert(IEntryPoint.PostOpReverted.selector);
        helper.probe(op, EEZBundlerSimulation.Phase.Execution);
        assertEq(paymaster.writes(), 0);
        assertEq(ep.getNonce(address(account), 0), 0);
    }

    function test_factoryCreationAndNonceRollBack() public {
        SimulationFactory factory = new SimulationFactory();
        address sender = factory.predicted(address(ep), vm.addr(KEY), bytes32(0));
        ep.depositTo{value: 1 ether}(sender);
        PackedUserOperation memory op = operation();
        op.sender = sender;
        op.accountGasLimits = bytes32((uint256(2_000_000) << 128) | 100_000);
        op.initCode =
            abi.encodePacked(address(factory), abi.encodeCall(factory.create, (address(ep), vm.addr(KEY), bytes32(0))));
        helper.probe(op, EEZBundlerSimulation.Phase.Execution);
        assertEq(sender.code.length, 0);
        assertEq(ep.getNonce(sender, 0), 0);
        assertEq(ep.balanceOf(sender), 1 ether);
    }

    function test_emptyCallDataSkipsRevertingFallback() public {
        PackedUserOperation memory op = operation();
        op.callData = hex"";
        helper.probe(op, EEZBundlerSimulation.Phase.Execution);
        assertEq(account.writes(), 0);
        assertEq(ep.getNonce(address(account), 0), 0);
    }

    function test_delegateContextProbeRejected() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.DelegateAndRevert.selector,
                false,
                abi.encodeWithSelector(EEZBundlerSimulation.DelegateProbeForbidden.selector)
            )
        );
        ep.delegateAndRevert(
            address(helper), abi.encodeCall(helper.probe, (operation(), EEZBundlerSimulation.Phase.Execution))
        );
    }

    function test_domainAndCreatorMatchCanonical() public view {
        assertEq(helper.getDomainSeparatorV4(), ep.getDomainSeparatorV4());
        assertEq(address(helper.senderCreator()), address(ep.senderCreator()));
    }

    function test_existingDependencyWorksWithEntryPointV08Runtime() public {
        address canonical = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;
        vm.etch(canonical, Static.ENTRY_POINT_V08_BYTES);
        IEntryPoint v08 = IEntryPoint(canonical);
        EEZBundlerSimulation simulation = new EEZBundlerSimulation(canonical);
        SimulationAccount sender = new SimulationAccount(v08, vm.addr(KEY));
        v08.depositTo{value: 1 ether}(address(sender));
        PackedUserOperation memory op = operation();
        op.sender = address(sender);
        simulation.probe(op, EEZBundlerSimulation.Phase.Execution);
        assertEq(sender.writes(), 0);
        assertEq(v08.getNonce(address(sender), 0), 0);
        assertEq(v08.balanceOf(address(sender)), 1 ether);
    }
}
