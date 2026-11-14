// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ISenderCreator} from "account-abstraction/interfaces/ISenderCreator.sol";
import {IAccountExecute} from "account-abstraction/interfaces/IAccountExecute.sol";
import {IPaymaster} from "account-abstraction/interfaces/IPaymaster.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";

/// @notice Rollback-only gas probes for EEZ composers without state overrides.
/// @dev Estimation deliberately ignores returned validationData, including signature
/// failure and time ranges. A successful probe never authorizes an operation.
/// Always preflight the real handleOps with its final signature before submission.
contract EEZBundlerSimulation is EntryPoint {
    using TransientSlot for *;

    // Match EntryPoint v0.8's OpenZeppelin transient reentrancy guard.
    bytes32 private constant SIMULATION_REENTRANCY_SLOT =
        0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00;

    enum Phase {
        Validation,
        Execution
    }

    EntryPoint public immutable canonicalEntryPoint;
    ISenderCreator private immutable canonicalSenderCreator;

    error InvalidEntryPoint();
    error OnlyCanonicalContext();
    error DelegateProbeForbidden();
    error UnexpectedDelegateResult();
    error SimulationReentrancy();

    modifier simulationNonReentrant() {
        if (SIMULATION_REENTRANCY_SLOT.asBoolean().tload()) revert SimulationReentrancy();
        SIMULATION_REENTRANCY_SLOT.asBoolean().tstore(true);
        _;
        SIMULATION_REENTRANCY_SLOT.asBoolean().tstore(false);
    }

    constructor(address entryPoint_) {
        if (entryPoint_.code.length == 0) revert InvalidEntryPoint();
        canonicalEntryPoint = EntryPoint(payable(entryPoint_));
        canonicalSenderCreator = canonicalEntryPoint.senderCreator();
    }

    function senderCreator() public view override returns (ISenderCreator) {
        return canonicalSenderCreator;
    }

    // An external call to the canonical implementation uses its own EIP712
    // cache/domain; the helper's constructor immutables must not affect hashing.
    function getDomainSeparatorV4() public view override returns (bytes32) {
        return canonicalEntryPoint.getDomainSeparatorV4();
    }

    // Account and paymaster validation must receive the deployed EntryPoint's hash.
    function _validateAccountPrepayment(
        uint256 opIndex,
        PackedUserOperation calldata op,
        UserOpInfo memory opInfo,
        uint256 requiredPrefund
    ) internal override returns (uint256) {
        opInfo.userOpHash = canonicalEntryPoint.getUserOpHash(op);
        return super._validateAccountPrepayment(opIndex, op, opInfo, requiredPrefund);
    }

    /// @notice Returns normally only when the requested simulation succeeds.
    /// @dev All simulated changes have already reverted when this returns.
    function probe(PackedUserOperation calldata op, Phase phase) external {
        if (address(this) == address(canonicalEntryPoint)) revert DelegateProbeForbidden();
        try canonicalEntryPoint.delegateAndRevert(address(this), abi.encodeCall(this.simulate, (op, phase))) {
            revert UnexpectedDelegateResult();
        } catch (bytes memory reason) {
            if (reason.length < 4 || bytes4(reason) != DelegateAndRevert.selector) {
                _bubble(reason);
            }
            // Strip the custom error selector before decoding its arguments.
            bytes memory payload = new bytes(reason.length - 4);
            for (uint256 i; i < payload.length; ++i) {
                payload[i] = reason[i + 4];
            }
            (bool success, bytes memory result) = abi.decode(payload, (bool, bytes));
            if (!success) _bubble(result);
        }
    }

    /// @dev May only execute through canonicalEntryPoint.delegateAndRevert.
    /// Returned signature/aggregator/time data is intentionally not enforced.
    function simulate(PackedUserOperation calldata op, Phase phase) external simulationNonReentrant {
        if (address(this) != address(canonicalEntryPoint)) revert OnlyCanonicalContext();
        UserOpInfo memory info;
        _validatePrepayment(0, op, info);
        if (phase == Phase.Validation) return;

        bytes memory callData = op.callData;
        if (bytes4(op.callData) == IAccountExecute.executeUserOp.selector) {
            callData = abi.encodeCall(IAccountExecute.executeUserOp, (op, info.userOpHash));
        }
        uint256 beforeExecution = gasleft();
        if (callData.length != 0) {
            (bool success, bytes memory result) = op.sender.call{gas: info.mUserOp.callGasLimit}(callData);
            if (!success) _bubble(result);
        }
        uint256 actualGas = info.preOpGas + beforeExecution - gasleft();
        _postExecution(
            IPaymaster.PostOpMode.opSucceeded, info, _getMemoryBytesFromOffset(info.contextOffset), actualGas
        );
    }

    function _bubble(bytes memory reason) private pure {
        assembly ("memory-safe") { revert(add(reason, 32), mload(reason)) }
    }
}
