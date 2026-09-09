// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {IMISTAccount} from "../interfaces/IMISTAccount.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";

contract AccountFactory {
    event AccountCreated(
        address account,
        address implementation,
        bytes32 owner,
        uint256 chainId,
        uint256 nonce
    );

    function createAccount(
        address implementation,
        bytes32 owner_,
        uint256 chainId_,
        uint256 nonce
    ) external returns (address) {
        bytes32 salt = _computeSalt(owner_, chainId_, nonce);
        address account = Clones.predictDeterministicAddress(
            implementation,
            salt
        );
        if (account.code.length != 0) return account;
        account = Clones.cloneDeterministic(implementation, salt);
        emit AccountCreated(account, implementation, owner_, chainId_, nonce);
        IMISTAccount(account).initialize(owner_, chainId_);
        return account;
    }

    function getAddress(
        address implementation,
        bytes32 owner_,
        uint256 chainId_,
        uint256 nonce
    ) external view returns (address) {
        bytes32 salt = _computeSalt(owner_, chainId_, nonce);
        return Clones.predictDeterministicAddress(implementation, salt);
    }

    function _computeSalt(
        bytes32 owner_,
        uint256 chainId_,
        uint256 nonce
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(owner_, chainId_, nonce));
    }
}
