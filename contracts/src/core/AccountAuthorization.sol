// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {IAccountAuthorization} from "./interfaces/IAccountAuthorization.sol";
import {IAccountRegistry} from "./interfaces/IAccountRegistry.sol";
import {AuthInputs} from "./types/AccountRegistryTypes.sol";
import {IVerifier} from "../verifiers/interfaces/IVerifier.sol";

contract AccountAuthorization is IAccountAuthorization {
    IAccountRegistry public immutable registry;
    IVerifier public immutable verifier;

    constructor(IAccountRegistry registry_, IVerifier verifier_) {
        if (address(registry_) == address(0) || address(verifier_) == address(0)) revert CannotBeNullAddress();
        registry = registry_;
        verifier = verifier_;
    }

    function verifyAuth(AuthInputs calldata auth, bytes calldata proof) external view returns (bool) {
        if (!registry.isValidRootsHash(auth.rootsHash)) return false;

        bytes32[] memory inputs = new bytes32[](8);
        inputs[0] = bytes32(auth.rootsHash);
        inputs[1] = auth.account;
        inputs[2] = auth.nullifier;
        inputs[3] = bytes32(uint256(auth.isOwner ? 1 : 0));
        inputs[4] = bytes32(uint256(uint160(auth.permissionHash)));
        inputs[5] = bytes32(uint256(auth.messageHash) >> 128);
        inputs[6] = bytes32(uint256(auth.messageHash) & type(uint128).max);
        inputs[7] = bytes32(registry.rootsRegistrySize(auth.rootsHash));
        try verifier.verify(proof, inputs) returns (bool valid) {
            return valid;
        } catch {
            return false;
        }
    }
}
