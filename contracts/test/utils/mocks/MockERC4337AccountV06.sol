// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {IAccount06} from "account-abstraction/legacy/v06/IAccount06.sol";
import {IEntryPoint} from "account-abstraction/legacy/v06/IEntryPoint06.sol";
import {UserOperation06 as UserOperation} from "account-abstraction/legacy/v06/UserOperation06.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";


contract MockERC4337AccountV06 is IAccount06, IERC1271, TokenCallbackHandler {
    struct Call {
        address dest;
        uint256 value;
        bytes func;
    }

    uint8 private constant SIG_VALIDATION_SUCCESS = 0;
    uint8 private constant SIG_VALIDATION_FAILED = 1;

    constructor() {}

    // solhint-disable-next-line no-empty-blocks
    receive() external payable {}

    /**
     * @dev See {BaseAccount-entryPoint}
     */
    function entryPoint() public view virtual returns (IEntryPoint) {
        return IEntryPoint(0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789);
    }

    function getNonce() public view virtual returns (uint256) {
        return entryPoint().getNonce(address(this), 0);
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

    /**
     * execute a transaction (called directly from owner, or by entryPoint)
     * @param dest destination address to call
     * @param value the value to pass in this call
     * @param func the calldata to pass in this call
     */
    function execute(
        address dest,
        uint256 value,
        bytes calldata func
    ) external {
        _requireFromEntryPoint();
        _call(dest, value, func);
    }

    /**
     * execute a sequence of transactions
     * @dev to reduce gas consumption for trivial case (no value), use a zero-length array to mean zero value
     * @param ops an array of Calls to execute
     */
    function executeBatch(Call[] calldata ops) external {
        _requireFromEntryPoint();
        for (uint256 i = 0; i < ops.length; i++) {
            _call(ops[i].dest, ops[i].value, ops[i].func);
        }
    }

    function validateUserOp(
        UserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData) {
        _requireFromEntryPoint();
        validationData = _validateSignature(userOp, userOpHash);
        _payPrefund(missingAccountFunds);
    }

    function _call(address target, uint256 value, bytes memory data) internal {
        (bool success, bytes memory result) = target.call{value: value}(data);
        if (!success) {
            assembly {
                revert(add(result, 32), mload(result))
            }
        }
    }

    function _requireFromEntryPoint() internal virtual view {
        require(msg.sender == address(entryPoint()), "account: not from EntryPoint");
    }

    /// implement template method of BaseAccount
    function _validateSignature(
        UserOperation calldata userOp,
        bytes32 userOpHash
    ) internal virtual returns (uint256 validationData) {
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

    function _payPrefund(uint256 missingAccountFunds) internal virtual {
        if (missingAccountFunds != 0) {
            (bool success,) = payable(msg.sender).call{value : missingAccountFunds, gas : type(uint256).max}("");
            (success);
            //ignore failure (its EntryPoint's job to verify, not account.)
        }
    }
}
