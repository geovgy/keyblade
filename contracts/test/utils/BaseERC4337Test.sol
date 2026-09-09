// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {UserOperation06 as UserOperation} from "account-abstraction/legacy/v06/UserOperation06.sol";
import {IEntryPoint} from "account-abstraction/legacy/v06/IEntryPoint06.sol";
import {BaseTest} from "./BaseTest.sol";
import {UserOpLib} from "./libraries/UserOpLib.sol";
import {Static} from "./libraries/Static.sol";

abstract contract BaseERC4337Test is BaseTest {
    IEntryPoint internal ENTRY_POINT;

    function _setEntryPoint(address entryPoint_) internal {
        ENTRY_POINT = IEntryPoint(entryPoint_);
    }

    function entryPoint() internal view returns (IEntryPoint) {
        if (ENTRY_POINT == IEntryPoint(address(0))) {
            return UserOpLib.ENTRY_POINT;
        }
        return ENTRY_POINT;
    }

    function _etchEntryPoint() internal {
        vm.etch(address(entryPoint()), Static.ENTRY_POINT_V06_BYTES);
    }

    function _sendUserOperation(
        UserOperation memory userOp,
        address bundler_
    ) internal {
        UserOperation[] memory ops = new UserOperation[](1);
        ops[0] = userOp;
        entryPoint().handleOps(ops, payable(bundler_));
    }

    function _getUserOp(
        address account,
        uint256 userOpNonce,
        bytes memory userOpCalldata,
        bytes memory paymasterAndData
    ) internal pure returns (UserOperation memory userOp) {
        userOp = UserOperation({
            sender: address(account),
            nonce: userOpNonce,
            initCode: "",
            callData: userOpCalldata,
            callGasLimit: 80_000,
            verificationGasLimit: 500_000,
            preVerificationGas: 200_000_000,
            maxFeePerGas: 1_000_000,
            maxPriorityFeePerGas: 1_000_000,
            paymasterAndData: paymasterAndData,
            signature: ""
        });
    }

    function _getUserOpHash(
        UserOperation memory userOp
    ) internal view returns (bytes32) {
        return entryPoint().getUserOpHash(userOp);
    }

    function _getRequiredGas(UserOperation memory userOp) internal pure returns (uint256) {
        return UserOpLib._getRequiredGas(userOp);
    }

    function _getRequiredPrefund(UserOperation memory userOp) internal pure returns (uint256) {
        return UserOpLib._getRequiredPrefund(userOp);
    }
}
