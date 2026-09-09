// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";

contract StealthAccountFactory {
    event StealthAccountCreated(
        address account,
        address implementation,
        uint256 ownerHash,
        bytes32 salt
    );

    function createAccount(
        address implementation,
        uint256 ownerHash,
        bytes32 salt
    ) external payable returns (address) {
        bytes memory bytecode = _getCreationCode(
            implementation,
            ownerHash,
            salt
        );
        address account = Create2.computeAddress(salt, keccak256(bytecode));
        if (account.code.length != 0) return account;
        account = Create2.deploy(msg.value, salt, bytecode);
        emit StealthAccountCreated(account, implementation, ownerHash, salt);
        return account;
    }

    function getAddress(
        address implementation,
        uint256 ownerHash,
        bytes32 salt
    ) external view returns (address) {
        bytes memory bytecode = _getCreationCode(
            implementation,
            ownerHash,
            salt
        );
        address account = Create2.computeAddress(salt, keccak256(bytecode));
        return account;
    }

    function _getCreationCode(
        address implementation_,
        uint256 ownerHash_,
        bytes32 salt_
    ) internal pure returns (bytes memory) {
        return
            abi.encodePacked(
                hex"3d60ad80600a3d3981f3363d3d373d3d3d363d73",
                implementation_,
                hex"5af43d82803e903d91602b57fd5bf3",
                abi.encode(salt_, ownerHash_)
            );
    }
}
