// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {UserOperation06 as UserOperation} from "account-abstraction/legacy/v06/UserOperation06.sol";
import {IEntryPoint} from "account-abstraction/legacy/v06/IEntryPoint06.sol";

library UserOpLib {
    // EntryPoint v0.6
    IEntryPoint internal constant ENTRY_POINT = IEntryPoint(0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789);

    function _sendUserOperation(address bundler, UserOperation memory userOp) internal {
        UserOperation[] memory ops = new UserOperation[](1);
        ops[0] = userOp;
        ENTRY_POINT.handleOps(ops, payable(bundler));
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

    function _getUserOpHash(UserOperation memory userOp) internal view returns (bytes32) {
        return ENTRY_POINT.getUserOpHash(userOp);
    }

    function _getRequiredPrefund(UserOperation memory userOp) internal pure returns (uint256) {
        return _getRequiredGas(userOp) * userOp.maxFeePerGas;
    }

    function _getRequiredGas(UserOperation memory userOp) internal pure returns (uint256) {
        return userOp.callGasLimit + userOp.verificationGasLimit * 3 + userOp.preVerificationGas;
    }
}
    