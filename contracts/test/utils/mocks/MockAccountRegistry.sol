// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {AccountRegistry} from "../../../src/core/AccountRegistry.sol";
import {Keystore} from "../../../src/core/types/AccountRegistryTypes.sol";
import {ICrossL2ProverV2} from "../../../src/utils/interfaces/ICrossL2ProverV2.sol";

contract MockAccountRegistry  {
    constructor(address poseidon2, ICrossL2ProverV2 crossL2Prover)  {}

    // function mock_hashKeystore(Keystore calldata data) public view returns (bytes32) {
    //     return super._toTypedDataHash(data.account, data.root, data.nonce);
    // }

    function _verifySignatureProof(
        uint256 /* registryRoot */,
        bytes32 /* messageHash */,
        bytes32 /* nullifierHash */,
        bytes calldata /* proof */
    ) internal  pure returns (bool) {
        return true;
    }

    function _verifySignatureProofWithRole(
        uint256 /* registryRoot */,
        bytes32 /* messageHash */,
        uint256 /* signerRole */,
        bytes32 /* nullifierHash */,
        bytes calldata /* proof */
    ) internal  pure returns (bool) {
        return true;
    }

    function _verifySignatureProofWithAddressAndRole(
        uint256 /* registryRoot */,
        bytes32 /* messageHash */,
        address /* account */,
        uint256 /* signerRole */,
        bytes32 /* nullifierHash */,
        bytes calldata /* proof */
    ) internal  pure returns (bool) {
        return true;
    }
}