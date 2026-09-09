// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/core/UserOperationLib.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IMISTAccount} from "../interfaces/IMISTAccount.sol";
import {SNARK_SCALAR_FIELD} from "../../utils/Constants.sol";
import {IAccountRegistry} from "../../core/interfaces/IAccountRegistry.sol";
import {AccountRole, RegistrySignals} from "../../core/types/AccountRegistryTypes.sol";
import {IVerifier} from "../../verifiers/interfaces/IVerifier.sol";

contract AccountV08 is BaseAccount, TokenCallbackHandler, IERC1271, IMISTAccount {
    IEntryPoint internal immutable _entryPoint;
    IAccountRegistry internal immutable _registry; // MIST Registry address
    
    IVerifier public immutable verifier; // Verifier address

    bytes32 public owner; // keystore address or blinded hash of account in AccountRegistry
    uint256 internal _chainId; // Source Chain ID of keystore in AccountRegistry for validation

    struct HonkSignature {
        bytes proof;
        uint8 role;
        bytes32 nullifier;
        RegistrySignals registry;
        bytes permission;
    }

    struct SignerPermission {
        address account;
        uint64 chainId;
        uint256 startTime;
        uint256 endTime; // <-- set to 0 for infinite
        bytes callData; // <-- packed encoded - first 4 bytes: function selector - remaining bytes: function params
    }

    uint8 private constant SIG_VALIDATION_SUCCESS = 0;
    uint8 private constant SIG_VALIDATION_FAILED = 1;

    event ImplementationDeployed(
        address indexed implementation,
        address indexed registry,
        address verifier
    );
    event AccountInitialized(
        address indexed account,
        bytes32 indexed owner,
        uint256 indexed chainId
    );

    constructor(
        address entryPoint_,
        address registry_,
        address verifier_
    ) {
        require(entryPoint_ != address(0), "AccountV08: Invalid entrypoint address");
        require(registry_ != address(0), "AccountV08: Invalid registry address");
        require(verifier_ != address(0), "AccountV08: Invalid verifier address");
        _entryPoint = IEntryPoint(entryPoint_);
        _registry = IAccountRegistry(registry_);
        verifier = IVerifier(verifier_);
        emit ImplementationDeployed(address(this), registry_, verifier_);
    }

    // solhint-disable-next-line no-empty-blocks
    receive() external payable {}

    /**
     * @dev See {BaseAccount-entryPoint}
     */
    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    function registry() public view returns (IAccountRegistry, uint256) {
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

    /// @notice Initializes the account with the `owner`.
    ///
    /// @dev Reverts if the account has been initialized.
    ///
    /// @param owner_ The account address of keystore in AccountRegistry
    /// @param chainId_ The source chain ID of keystore in AccountRegistry
    function initialize(
        bytes32 owner_,
        uint256 chainId_
    ) external payable virtual {
        require(chainId_ != 0, "AccountV08: Invalid chain ID");
        require(owner == bytes32(0), "AccountV08: Account already initialized");
        require(owner_ != bytes32(0), "AccountV08: Invalid owner address");
        owner = owner_;
        _chainId = chainId_;
        emit AccountInitialized(address(this), owner_, chainId_);
    }

    /// implement template method of BaseAccount
    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal virtual override returns (uint256 validationData) {
        HonkSignature memory honkSignature = abi.decode(
            userOp.signature,
            (HonkSignature)
        );
        if (!_isValidRole(
            userOp, 
            honkSignature.role, 
            honkSignature.permission
        )) return SIG_VALIDATION_FAILED;
        if (!_isValidRegistryRoot(honkSignature.registry)) return SIG_VALIDATION_FAILED;
        if (!_isValidProof(
            honkSignature.registry, 
            userOpHash, 
            honkSignature.role, 
            honkSignature.nullifier,
            honkSignature.permission,
            honkSignature.proof
        )) return SIG_VALIDATION_FAILED;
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
        HonkSignature memory honkSignature = abi.decode(
            signature,
            (HonkSignature)
        );
        if (!_isAdminRole(honkSignature.role)) return false;
        if (!_isValidRegistryRoot(honkSignature.registry)) return false;
        return _isValidProof(
            honkSignature.registry, 
            hash, 
            honkSignature.role, 
            honkSignature.nullifier, 
            honkSignature.permission,
            honkSignature.proof
        );
    }

    function _isValidProof(
        RegistrySignals memory registrySignals,
        bytes32 msgHash,
        uint8 role,
        bytes32 nullifier,
        bytes memory permission,
        bytes memory proof
    ) internal view virtual returns (bool) {
        bool enforcePermission = _isAdminRole(role);
        bytes32[] memory publicInputs = new bytes32[](8);
        publicInputs[0] = bytes32(uint256(enforcePermission ? 1 : 0));
        publicInputs[1] = bytes32(registrySignals.root);
        publicInputs[2] = bytes32(registrySignals.nullifierRoot);
        publicInputs[3] = bytes32(uint256(msgHash) % SNARK_SCALAR_FIELD);
        publicInputs[4] = owner;
        publicInputs[5] = bytes32(nullifier);
        publicInputs[6] = bytes32(uint256(role));
        publicInputs[7] = bytes32(enforcePermission ? _toHashedPermission(permission) : bytes20(0));
        return verifier.verify(proof, publicInputs);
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

    function _isValidRole(
        PackedUserOperation calldata userOp, 
        uint8 role,
        bytes memory permission
    ) internal view returns (bool) {
        if (_isAdminRole(role)) return true;
        if (_isSpenderRole(role)) {
            // Decode the permission and check if it is valid
            return _isValidPermission(userOp, permission);
        }
        return false;
    }

    function _isAdminRole(uint8 role) internal pure returns (bool) {
        return role == uint8(AccountRole.ADMIN);
    }

    function _isSpenderRole(uint8 role) internal pure returns (bool) {
        return role == uint8(AccountRole.SPENDER);
    }

    function _isValidPermission(
        PackedUserOperation calldata userOp, 
        bytes memory permission
    ) internal view returns (bool) {
        SignerPermission memory signerPermission = abi.decode(
            permission,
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

    function _toHashedPermission(bytes memory permission) internal pure returns (bytes20) {
        return bytes20(keccak256(permission));
    }
}
