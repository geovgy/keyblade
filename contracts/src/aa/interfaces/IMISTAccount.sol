// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {IAccountRegistry} from "../../core/interfaces/IAccountRegistry.sol";
import {IAccountAuthorization} from "../../core/interfaces/IAccountAuthorization.sol";

interface IMISTAccount {
    function owner() external view returns (bytes32);
    function registry() external view returns (IAccountRegistry, uint256 chainId);
    function verifier() external view returns (IAccountAuthorization);
    function initialize(bytes32 owner_, uint256 chainId_) external payable;
}
