// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.19;

import {AccountEntry, BatchInsertionEntry, RegistrySignals, Keystore} from "../types/AccountRegistryTypes.sol";

interface IAccountRegistry {
    event AccountSet(
        uint256 indexed treeNumber, 
        uint256 indexed registryLeaf, 
        uint256 nullifier, 
        uint256 nullifierHash
    );
    event AccountPending(
        uint256 indexed pendingIndex,
        uint256 indexed treeNumber,
        uint256 indexed registryLeaf,
        uint256 nullifier,
        uint256 nullifierHash
    );
    event BatchInsertion(
        uint256 indexed treeNumber, 
        uint256 indexed startIndex, 
        uint256[] leaves, 
        uint256[] subtrees
    );
    event RootsUpdated(
        uint256 indexed treeNumber, 
        uint256 indexed registryRoot, 
        uint256 indexed nullifierRoot, 
        uint256 chainId, 
        uint256 timestamp
    );

    error NotSourceChain();
    error CannotBeSourceChain();
    error CannotBeNullAddress();
    error CannotBeZeroValue();
    error MerkleRootCannotBeZero();
    error InvalidRegistryTreeNumber();

    function batchOnlyDeadline() external view returns (uint256);

    function broadcastRoots(uint256 treeNumber) external;

    function setAccount(AccountEntry calldata entry, bytes calldata proof, bool addToBatch) external;

    function setAccountBatch(BatchInsertionEntry calldata batch, bytes calldata proof) external;

    function getPendingEntries() external view returns (AccountEntry[] memory entries);
    
    function isNullifierHashUsed(uint256 nullifierHash) external view returns (bool);

    function roots(uint256 treeNumber) external view returns (uint256 registryRoot, uint256 nullifierRoot);

    function currentTrees() external view returns (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot);

    function validRoots(uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) external view returns (bool);

    function validRoots(uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot, uint256 sourceChainId, bytes calldata sourceProof) external view returns (bool valid, string memory reason);
    
    ////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
    // OLD IMPLEMENTATION TO BE REMOVED/CHANGED BELOW
    ////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

    // error NotSourceChain();
    // error CannotBeSourceChain();
    // error UnauthorizedUpdater(address sender);
    // error CannotBeNullAddress();
    // error CannotBeZeroValue();
    // error UnregisteredAccount(address account);
    // error AlreadyRegisteredAccount(address account);
    // error InvalidSignature(address account);
    // error InvalidNonce(address account);
    // error MerkleRootCannotBeZero();
    // error InvalidRegistryTreeNumber();

    // event Register(
    //     uint256 indexed tree,
    //     uint256 indexed index,
    //     address indexed account,
    //     uint256 leaf
    // );
    
    // event Update(
    //     uint256 indexed tree,
    //     uint256 indexed index,
    //     address indexed account,
    //     uint256 oldLeaf,
    //     uint256 newLeaf
    // );

    // event AccountInfo(
    //     address indexed account,
    //     uint256 keystoreRoot,
    //     uint256 treeNumber,
    //     uint256 leafIndex
    // );

    // event RegistryRoot(
    //     uint256 indexed treeNumber,
    //     uint256 indexed root,
    //     uint64 chainId,
    //     uint256 timestamp
    // );

    // function ROOT_VALIDITY_DURATION() external view returns (uint256);

    // function register(uint256 keystoreRoot) external returns (uint256 treeNumber, uint256 leafIndex);

    // function register(
    //     Keystore calldata data,
    //     bytes calldata signature
    // ) external returns (uint256 treeNumber, uint256 leafIndex);

    // function update(
    //     Keystore calldata data,
    //     bytes calldata signature
    // ) external;

    // function nonceOf(address account) external view returns (uint256);

    // function exists(address account) external view returns (bool);

    // function keystoreOf(address account) external view returns (uint256 keystoreRoot, uint256 treeNumber, uint40 leafIndex);

    // function root(uint256 treeNumber) external view returns (uint256);

    // function currentRoot() external view returns (uint256);

    // function currentTreeNumber() external view returns (uint256);

    // function isValidRoot(
    //     uint256 treeNumber,
    //     uint256 merkleRoot
    // ) external view returns (bool);

    // function isValidRoot(
    //     uint256 treeNumber,
    //     uint256 merkleRoot,
    //     uint256 sourceChainId,
    //     bytes calldata sourceProof
    // ) external view returns (bool, string memory);

    function verifyInRegistry(
        RegistrySignals calldata signals,
        bytes32 messageHash,
        bytes32 nullifierHash,
        bytes calldata proof
    ) external view returns (bool);

    function verifyInRegistryWithRole(
        RegistrySignals calldata signals,
        bytes32 messageHash,
        uint256 signerRole,
        bytes32 nullifierHash,
        bytes calldata proof
    ) external view returns (bool);

    function verifyInRegistryWithAddressAndRole(
        RegistrySignals calldata signals,
        bytes32 messageHash,
        address account,
        uint256 signerRole,
        bytes32 nullifierHash,
        bytes calldata proof
    ) external view returns (bool);
}
