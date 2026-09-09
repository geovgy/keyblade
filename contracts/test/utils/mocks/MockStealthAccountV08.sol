// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {StealthAccountV08} from "../../../src/aa/accounts/StealthAccountV08.sol";

contract MockStealthAccountV08 is StealthAccountV08 {
    constructor(
        address entryPoint_,
        address registry_,
        uint64 chainId_
    ) StealthAccountV08(entryPoint_, registry_, chainId_) {}

    function _verifyProof(
        bytes32[] memory /* publicInputs */,
        bytes memory /* proof */
    ) internal pure override returns (bool) {
        return true;
    }
}