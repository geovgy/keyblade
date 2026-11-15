// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.19;

import {AccountEntry} from "../types/AccountRegistryTypes.sol";

interface IAccountRegistry {
    event AccountSet(
        uint256 indexed epoch,
        uint256 indexed registryIndex,
        uint256 indexed registryLeaf,
        uint256 previousTreeEpoch,
        uint256 updateNullifier,
        uint256 nonceNullifier
    );
    error CannotBeNullAddress();

    function setAccount(AccountEntry calldata entry, bytes calldata proof) external;

    /// @dev Each index is optional: type(uint256).max selects automatic predecessor lookup.
    /// The update predecessor is evaluated after nonce insertion, which may change the same tree.
    function setAccount(
        AccountEntry calldata entry,
        bytes calldata proof,
        uint256 nonceLowNullifierIndex,
        uint256 updateLowNullifierIndex
    ) external;

    function currentEpoch() external view returns (uint256);

    function nonceNullifierLeaves(uint256 nonceNullifier) external view returns (uint256 epoch, uint256 leafIndex);

    function rootsEpoch(uint256 rootsHash) external view returns (uint256);

    function rootsRegistrySize(uint256 rootsHash) external view returns (uint256);

    function isNonceNullifierUsed(uint256 nonceNullifier) external view returns (bool);

    function isValidRootsHash(uint256 rootsHash) external view returns (bool);

    function roots(uint256 epoch) external view returns (uint256 registryRoot, uint256 nullifierRoot);

    function currentTrees() external view returns (uint256 epoch, uint256 registryRoot, uint256 nullifierRoot);

    function validRoots(uint256 epoch, uint256 registryRoot, uint256 nullifierRoot) external view returns (bool);
}
