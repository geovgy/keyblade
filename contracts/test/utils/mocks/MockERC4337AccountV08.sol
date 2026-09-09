// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/core/UserOperationLib.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";


contract MockERC4337AccountV08 is BaseAccount, TokenCallbackHandler, IERC1271 {
    uint8 private constant SIG_VALIDATION_SUCCESS = 0;
    uint8 private constant SIG_VALIDATION_FAILED = 1;

    constructor() {}

    // solhint-disable-next-line no-empty-blocks
    receive() external payable {}

    /**
     * @dev See {BaseAccount-entryPoint}
     */
    function entryPoint() public pure override returns (IEntryPoint) {
        return IEntryPoint(0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108);
    }

    function isValidSignature(
        bytes32 hash,
        bytes calldata signature
    ) external pure override returns (bytes4) {
        if (_isValidSignature(hash, signature)) {
            return IERC1271.isValidSignature.selector;
        }
        return bytes4(0);
    }

    /// implement template method of BaseAccount
    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal virtual override returns (uint256 validationData) {
        if (!_isValidSignature(userOpHash, userOp.signature)) 
            return SIG_VALIDATION_FAILED;
        return SIG_VALIDATION_SUCCESS;
    }

    function _isValidSignature(
        bytes32 /* hash */,
        bytes calldata /* signature */
    ) internal pure virtual returns (bool) {
        return true;
    }
}
