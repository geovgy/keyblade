// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {AuthInputs} from "../types/AccountRegistryTypes.sol";

interface IAccountAuthorization {
    error CannotBeNullAddress();

    /// @notice Checks the registry roots hash and verifies the authorization proof.
    function verifyAuth(AuthInputs calldata auth, bytes calldata proof) external view returns (bool);
}
