// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {IAccountRegistry} from "../../core/interfaces/IAccountRegistry.sol";

interface IMISTStealthAccount {
    function registry() external view returns (IAccountRegistry, uint64 chainId);
    function ownerHash() external view returns (uint256);
}
