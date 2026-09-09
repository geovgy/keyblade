// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";

library UserOpV08Lib {
    // EntryPoint v0.8
    IEntryPoint internal constant ENTRY_POINT = IEntryPoint(0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108);

    uint256 public constant PAYMASTER_VALIDATION_GAS_OFFSET = 20;
    uint256 public constant PAYMASTER_POSTOP_GAS_OFFSET = 36;
    uint256 public constant PAYMASTER_DATA_OFFSET = 52;

    function _sendUserOperation(address bundler, PackedUserOperation memory userOp) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;
        ENTRY_POINT.handleOps(ops, payable(bundler));
    }

    function _getUserOp(
        address account,
        uint256 userOpNonce,
        bytes memory userOpCalldata,
        bytes memory paymasterAndData
    ) internal pure returns (PackedUserOperation memory userOp) {
        // accountGasLimits
        uint128 callDataGasLimit = 80_000;
        uint128 verificationGasLimit = 500_000;
        // gasFees
        uint128 maxFeePerGas = 1_000_000;
        uint128 maxPriorityFeePerGas = 1_000_000;
        
        userOp = PackedUserOperation({
            sender: address(account),
            nonce: userOpNonce,
            initCode: "",
            callData: userOpCalldata,
            accountGasLimits: bytes32(abi.encodePacked(verificationGasLimit, callDataGasLimit)),
            preVerificationGas: 200_000_000,
            gasFees: bytes32(abi.encodePacked(maxPriorityFeePerGas, maxFeePerGas)),
            paymasterAndData: paymasterAndData,
            signature: ""
        });
    }

    function _getUserOpHash(PackedUserOperation memory userOp) internal view returns (bytes32) {
        return ENTRY_POINT.getUserOpHash(userOp);
    }

    function _getRequiredPrefund(PackedUserOperation calldata userOp) internal pure returns (uint256) {
        uint256 maxFeePerGas = unpackLow128(userOp.gasFees);
        return _getRequiredGas(userOp) * maxFeePerGas;
    }

    function _getRequiredGas(PackedUserOperation calldata userOp) internal pure returns (uint256) {
        (uint256 verificationGasLimit, uint256 callGasLimit) = unpackUints(userOp.accountGasLimits);
        if (userOp.paymasterAndData.length > 0) {
            (, uint256 pmValidationGasLimit, uint256 pmPostOpGasLimit) = unpackPaymasterStaticFields(userOp.paymasterAndData);
            return callGasLimit + verificationGasLimit + userOp.preVerificationGas + pmValidationGasLimit + pmPostOpGasLimit;
        }
        return callGasLimit + verificationGasLimit + userOp.preVerificationGas;
    }

    function unpackUints(
        bytes32 packed
    ) internal pure returns (uint256 high128, uint256 low128) {
        return (unpackHigh128(packed), unpackLow128(packed));
    }

    // Unpack just the high 128-bits from a packed value
    function unpackHigh128(bytes32 packed) internal pure returns (uint256) {
        return uint256(packed) >> 128;
    }

    // Unpack just the low 128-bits from a packed value
    function unpackLow128(bytes32 packed) internal pure returns (uint256) {
        return uint128(uint256(packed));
    }

    function unpackPaymasterStaticFields(
        bytes calldata paymasterAndData
    ) internal pure returns (address paymaster, uint256 validationGasLimit, uint256 postOpGasLimit) {
        return (
            address(bytes20(paymasterAndData[: PAYMASTER_VALIDATION_GAS_OFFSET])),
            uint128(bytes16(paymasterAndData[PAYMASTER_VALIDATION_GAS_OFFSET : PAYMASTER_POSTOP_GAS_OFFSET])),
            uint128(bytes16(paymasterAndData[PAYMASTER_POSTOP_GAS_OFFSET : PAYMASTER_DATA_OFFSET]))
        );
    }

    function packPaymasterAndData(
        address paymaster,
        uint256 validationGasLimit,
        uint256 postOpGasLimit,
        bytes memory data
    ) internal pure returns (bytes memory) {
        return abi.encodePacked(
            paymaster,
            bytes16(uint128(validationGasLimit)),
            bytes16(uint128(postOpGasLimit)),
            data
        );
    }
}