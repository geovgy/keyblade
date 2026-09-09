// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/core/UserOperationLib.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IMISTStealthAccount} from "../interfaces/IMISTStealthAccount.sol";
import {IAccountRegistry} from "../../core/interfaces/IAccountRegistry.sol";
import {SNARK_SCALAR_FIELD} from "../../utils/Constants.sol";

import {AccountRole, RegistrySignals, ACL_STEALTH_ACCOUNT_ROLE} from "../../core/types/AccountRegistryTypes.sol";
// import {StealthAccountSignatureVerifierLib} from "../../libraries/StealthAccountSignatureHonkVerifier.sol";
import {StealthAccountWRoleSignatureHonkVerifierLib} from "../../verifiers/libraries/StealthAccountWRoleSignatureHonkVerifierLib.sol";

contract StealthAccountV08 is BaseAccount, TokenCallbackHandler, IERC1271, IMISTStealthAccount {
    IEntryPoint internal immutable _entryPoint;
    IAccountRegistry internal immutable _registry; // MIST Registry address
    uint64 internal immutable _chainId; // Chain ID of MIST Registry for validation

    struct SignerRole {
        uint8 role;
        bytes permission;
    }

    struct SignerPermission {
        address account;
        uint64 chainId;
        uint256 startTime;
        uint256 endTime; // <-- set to 0 for infinite
        bytes callData; // <-- packed encoded - first 4 bytes: function selector - remaining bytes: function params
    }

    error InvalidEntryPoint();
    error InvalidRegistry();
    error InvalidChainID();

    uint8 private constant SIG_VALIDATION_SUCCESS = 0;
    uint8 private constant SIG_VALIDATION_FAILED = 1;

    constructor(
        address entryPoint_,
        address registry_,
        uint64 chainId_
    ) {
        if (entryPoint_ == address(0)) revert InvalidEntryPoint();
        if (registry_ == address(0)) revert InvalidRegistry();
        if (chainId_ == 0) revert InvalidChainID();
        _entryPoint = IEntryPoint(entryPoint_);
        _registry = IAccountRegistry(registry_);
        _chainId = chainId_;
    }

    // solhint-disable-next-line no-empty-blocks
    receive() external payable {}

    /**
     * @dev See {BaseAccount-entryPoint}
     */
    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    function registry() public view returns (IAccountRegistry, uint64 chainId) {
        return (_registry, _chainId);
    }

    function isValidSignature(
        bytes32 hash,
        bytes calldata signature
    ) external view override returns (bytes4) {
        if (_isValidSignature(hash, signature)) {
            return IERC1271.isValidSignature.selector;
        }
        return bytes4(0);
    }

    function ownerHash() public view returns (uint256) {
        bytes memory footer = new bytes(0x20);
        assembly {
            extcodecopy(address(), add(footer, 0x20), 0x4d, 0x20)
        }
        return abi.decode(footer, (uint256));
    }

    /// implement template method of BaseAccount
    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal virtual override returns (uint256 validationData) {
        if (!_isValidUserOpSignature(userOp, userOpHash))
            return SIG_VALIDATION_FAILED;
        return SIG_VALIDATION_SUCCESS;
    }

    /**
     * Determines if a given hash and signature are valid for this account
     * @param hash Hash of signed data
     * @param signature ECDSA signature or encoded contract signature (v=0) or encoded proof
     */
    function _isValidSignature(
        bytes32 hash,
        bytes calldata signature
    ) internal view virtual returns (bool) {
        (
            uint256 signatureNullifier,
            bytes memory proof, 
            RegistrySignals memory registrySignals,
            SignerRole memory signer
        ) = abi.decode(
            signature,
            (uint256, bytes, RegistrySignals, SignerRole)
        );
        if (!_isValidRegistryRoot(registrySignals)) {
            return false;
        }
        if (!_isAdminRole(signer.role)) {
            return false;
        }
        return _isValidProof(
            uint256(hash) % SNARK_SCALAR_FIELD, 
            registrySignals.root, 
            registrySignals.nullifierRoot,
            signatureNullifier,
            signer,
            proof
        );
    }

    function _isValidUserOpSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal view virtual returns (bool) {
        (
            uint256 signatureNullifier,
            bytes memory proof, 
            RegistrySignals memory registrySignals,
            SignerRole memory signer
        ) = abi.decode(
            userOp.signature,
            (uint256, bytes, RegistrySignals, SignerRole)
        );
        if (!_isValidRegistryRoot(registrySignals)) {
            return false;
        }
        if (!_isPermissionedSigner(userOp, signer)) {
            return false;
        }
        return _isValidProof(
            uint256(userOpHash) % SNARK_SCALAR_FIELD, 
            registrySignals.root, 
            registrySignals.nullifierRoot,
            signatureNullifier,
            signer,
            proof
        );
    }

    // function _isValidProof(
    //     uint256 msgHash,
    //     uint256 registryRoot,
    //     bytes memory proof
    // ) internal view virtual returns (bool) {
    //     bytes32[] memory publicInputs = new bytes32[](4);
    //     publicInputs[0] = bytes32(registryRoot);
    //     publicInputs[1] = bytes32(msgHash);
    //     publicInputs[2] = bytes32(ownerHash());
    //     publicInputs[3] = bytes32(ACL_STEALTH_ACCOUNT_ROLE);
    //     return StealthAccountSignatureVerifierLib.verify(
    //         proof,
    //         publicInputs
    //     );
    // }

    function _isValidProof(
        uint256 msgHash,
        uint256 registryRoot,
        uint256 nullifierRoot,
        uint256 signatureNullifier,
        SignerRole memory signer,
        bytes memory proof
    ) internal view virtual returns (bool) {
        bool enforcePermission = _isAdminRole(signer.role);
        bytes32[] memory publicInputs = new bytes32[](8);
        publicInputs[0] = bytes32(uint256(enforcePermission ? 1 : 0));
        publicInputs[1] = bytes32(registryRoot);
        publicInputs[2] = bytes32(msgHash);
        publicInputs[3] = bytes32(nullifierRoot);
        publicInputs[4] = bytes32(signatureNullifier);
        publicInputs[5] = bytes32(ownerHash());
        publicInputs[6] = bytes32(uint256(signer.role));
        publicInputs[7] = bytes32(enforcePermission ? _toHashedPermission(signer.permission) : bytes20(0));
        return _verifyProof(publicInputs, proof);
    }

    function _verifyProof(
        bytes32[] memory publicInputs,
        bytes memory proof
    ) internal view virtual returns (bool) {
        return StealthAccountWRoleSignatureHonkVerifierLib.verify(proof, publicInputs);
    }

    function _isValidRegistryRoot(RegistrySignals memory registrySignals) internal view returns (bool) {
        if (registrySignals.sourceChainId == block.chainid) {
            return _registry.validRoots(
                registrySignals.treeNumber, 
                registrySignals.root,
                registrySignals.nullifierRoot
            );
        } else {
            (bool valid,) = _registry.validRoots(
                registrySignals.treeNumber, 
                registrySignals.root, 
                registrySignals.nullifierRoot,
                registrySignals.sourceChainId, 
                registrySignals.proof
            );
            return valid;
        }
    }

    function _isPermissionedSigner(
        PackedUserOperation calldata userOp, 
        SignerRole memory signer
    ) internal view returns (bool) {
        if (_isAdminRole(signer.role)) return true;
        if (_isSpenderRole(signer.role)) {
            // Decode the permission
            SignerPermission memory signerPermission = abi.decode(
                signer.permission,
                (SignerPermission)
            );
            if (signerPermission.account != address(this)) return false;
            if (signerPermission.chainId != 0 && signerPermission.chainId != block.chainid) {
                return false;
            }
            if (signerPermission.startTime > block.timestamp) return false;
            if (signerPermission.endTime != 0 && signerPermission.endTime < block.timestamp) return false;
            if (signerPermission.callData.length >= 4) {
                bytes4 selector = bytes4(signerPermission.callData); // first 4 bytes of callData
                if (selector != bytes4(userOp.callData[:4])) return false;
                if (
                    signerPermission.callData.length > 4 
                    && keccak256(signerPermission.callData) != keccak256(userOp.callData)
                ) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }


    function _isAdminRole(uint8 role) internal pure returns (bool) {
        return role == uint8(AccountRole.ADMIN);
    }

    function _isSpenderRole(uint8 role) internal pure returns (bool) {
        return role == uint8(AccountRole.SPENDER);
    }

    function _toHashedPermission(bytes memory permission) internal pure returns (bytes20) {
        return bytes20(keccak256(permission));
    }
}
