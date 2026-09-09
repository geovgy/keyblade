// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.19;

import {Node} from "../../utils/libraries/IndexedMerkleTree.sol";

struct AccountEntry {
    uint8   role;
    uint256 timestamp;
    uint256 treeNumber;
    uint256 registryRoot;
    uint256 nullifierRoot;
    uint256 registryLeaf;
    uint256 nullifier;
    uint256 nullifierHash;
}

struct BatchInsertionEntry {
    uint256 size;
    uint256 newRegistryRoot;
    uint256 newRegistrySubtreeHash;
    uint256[] newRegistrySubtrees;
    uint256[] lowNullifierIndices;
    Node[] newNullifierNodes;
}

struct RegistrySignals {
    uint256 treeNumber;
    uint256 root;
    uint256 nullifierRoot;
    uint64 sourceChainId;
    bytes proof;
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