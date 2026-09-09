// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {BaseTest} from "./BaseTest.sol";
import {UserOpV08Lib} from "./libraries/UserOpV08Lib.sol";
import {Static} from "./libraries/Static.sol";

abstract contract BaseERC4337V08Test is BaseTest {
    IEntryPoint internal ENTRY_POINT;

    function _setEntryPoint(address entryPoint_) internal {
        ENTRY_POINT = IEntryPoint(entryPoint_);
    }

    function entryPoint() internal view returns (IEntryPoint) {
        if (ENTRY_POINT == IEntryPoint(address(0))) {
            return UserOpV08Lib.ENTRY_POINT;
        }
        return ENTRY_POINT;
    }

    function _etchEntryPoint() internal {
        vm.etch(address(entryPoint()), Static.ENTRY_POINT_V08_BYTES);
    }

    function _sendUserOperation(
        PackedUserOperation memory userOp,
        address bundler_
    ) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;
        entryPoint().handleOps(ops, payable(bundler_));
    }

    function _getUserOp(
        address account,
        uint256 userOpNonce,
        bytes memory userOpCalldata,
        bytes memory paymasterAndData
    ) internal pure returns (PackedUserOperation memory userOp) {
        return UserOpV08Lib._getUserOp(account, userOpNonce, userOpCalldata, paymasterAndData);
    }

    function _getUserOpHash(
        PackedUserOperation memory userOp
    ) internal view returns (bytes32) {
        return entryPoint().getUserOpHash(userOp);
    }

    function __getRequiredGas(PackedUserOperation calldata userOp) public pure returns (uint256) {
        return UserOpV08Lib._getRequiredGas(userOp);
    }

    function _getRequiredGas(PackedUserOperation memory userOp) internal view returns (uint256) {
        return this.__getRequiredGas(userOp);
    }

    function __getRequiredPrefund(PackedUserOperation calldata userOp) public pure returns (uint256) {
        return UserOpV08Lib._getRequiredPrefund(userOp);
    }

    function _getRequiredPrefund(PackedUserOperation memory userOp) internal view returns (uint256) {
        return this.__getRequiredPrefund(userOp);
    }

    function _packPaymasterAndData(
        address paymaster,
        bytes memory data
    ) internal pure returns (bytes memory) {
        uint256 validationGasLimit = 500_000;
        uint256 postOpGasLimit = 200_000_000;
        return UserOpV08Lib.packPaymasterAndData(
            paymaster, 
            validationGasLimit, 
            postOpGasLimit, 
            data
        );
    }
}
