// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.19;

struct AccountEntry {
    uint256 authTreeEpoch;
    uint256 previousTreeEpoch;
    uint256 authRootsHash;
    uint256 previousRootsHash;
    uint256 nonceRootsHash;
    uint256 registryLeaf;
    uint256 nonceNullifier;
    uint256 updateNullifier;
}

struct NonceNullifierLeaf {
    uint256 epoch;
    uint256 leafIndex;
}

/// @dev Public authorization values; the message hash is split into two 128-bit fields by the authorization contract.
struct AuthInputs {
    uint256 rootsHash;
    bytes32 account;
    bytes32 nullifier;
    bool isOwner;
    bytes20 permissionHash;
    bytes32 messageHash;
}

struct Keystore {
    address account;
    uint256 root;
    uint256 nonce;
}

enum AccountRole {
    VIEWER,
    SPENDER,
    ADMIN
}

// Access control levels
bytes32 constant ACL_REGISTRY_ADMIN_ROLE = 0x0000000000000000000000000000000000000000000000000000000000000002;
bytes32 constant ACL_REGISTRY_PERMIT_ROLE = 0x0000000000000000000000000000000000000000000000000000000000000001;

bytes32 constant ACL_ACCOUNT_ADMIN_ROLE = 0x0000000000000000000000000000000000000000000000000000000000000002;
bytes32 constant ACL_ACCOUNT_PERMIT_ROLE = 0x0000000000000000000000000000000000000000000000000000000000000001;

// Signers with this value at 1st byte (as u8) in their role can withdraw from stealth pool
bytes32 constant ACL_POOL_ADMIN_ROLE = 0x0000000000000000000000000000000000000000000000000000000000000008;
bytes32 constant ACL_POOL_PERMIT_ROLE = 0x0000000000000000000000000000000000000000000000000000000000000004;

uint8 constant ACCOUNT_ROLE_ADMIN = 2;
uint8 constant ACCOUNT_ROLE_SPENDER = 1;
uint8 constant ACCOUNT_ROLE_VIEWER = 0;

// Signers with this value at 2nd byte (as u8) in their role can sign for stealth accounts
bytes32 constant ACL_STEALTH_ACCOUNT_ROLE = 0x0000000000000000000000000000000000000000000000000000000000000024;
