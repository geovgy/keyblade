// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

library Poseidon2HashLib {
    function hash(address poseidon2, uint256[2] calldata input) public pure returns (uint256) {
        // (, bytes memory data) = poseidon2.staticcall(abi.encode(input[0], input[1]));
        // return abi.decode(data, (uint256));
        return IPoseidon2(poseidon2).hash_2(input[0], input[1]);
    }
    
    function hash(address poseidon2, uint256[3] calldata input) public pure returns (uint256) {
        // (, bytes memory data) = poseidon2.staticcall(abi.encode(input[0], input[1], input[2]));
        // return abi.decode(data, (uint256));
        return IPoseidon2(poseidon2).hash_3(input[0], input[1], input[2]);
    }

    function hash(address poseidon2, uint256[4] calldata input) public pure returns (uint256) {
        // (, bytes memory data) = poseidon2.staticcall(abi.encode(input[0], input[1], input[2], input[3]));
        // return abi.decode(data, (uint256));
        return IPoseidon2(poseidon2).hash_4(input[0], input[1], input[2], input[3]);
    }

    function hash(address poseidon2, uint256[5] calldata input) public pure returns (uint256) {
        // (, bytes memory data) = poseidon2.staticcall(abi.encode(input[0], input[1], input[2], input[3], input[4]));
        // return abi.decode(data, (uint256));
        return IPoseidon2(poseidon2).hash_5(input[0], input[1], input[2], input[3], input[4]);
    }

    function hash(address poseidon2, uint256[6] calldata input) public pure returns (uint256) {
        // (, bytes memory data) = poseidon2.staticcall(abi.encode(input[0], input[1], input[2], input[3], input[4], input[5]));
        // return abi.decode(data, (uint256));
        return IPoseidon2(poseidon2).hash_6(input[0], input[1], input[2], input[3], input[4], input[5]);
    }

    function hash(address poseidon2, uint256[] calldata input) public pure returns (uint256) {
        // (, bytes memory data) = poseidon2.staticcall(abi.encode(input));
        // return abi.decode(data, (uint256));
        return IPoseidon2(poseidon2).hash(input);
    }
}