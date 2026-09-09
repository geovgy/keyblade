// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {IAccountRegistry} from "../../core/interfaces/IAccountRegistry.sol";
import {IVerifier} from "../../verifiers/interfaces/IVerifier.sol";

interface IMISTAccount {
    function owner() external view returns (bytes32);
    function registry() external view returns (IAccountRegistry, uint256 chainId);
    function verifier() external view returns (IVerifier);
    function initialize(bytes32 owner_, uint256 chainId_) external payable;
}
