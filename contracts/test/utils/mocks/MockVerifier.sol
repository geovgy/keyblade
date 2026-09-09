// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import {ACL_POOL_ADMIN_ROLE, ACL_POOL_PERMIT_ROLE} from "../../../src/core/types/AccountRegistryTypes.sol";

contract MockVerifier {
    bool internal _checkForPoolRole;
    string internal _poolRoleType;
    bool internal _checkForChainId;
    uint256 internal _chainId;

    // Honk Verifier
    function verify(
        bytes calldata, // proof
        bytes32[] calldata publicSignals // public signals
    ) external view returns (bool r) {
        bool validPoolRole = true;
        if (_checkForPoolRole) {
            if (_isEqual(_poolRoleType, "full")) {
                validPoolRole = publicSignals[publicSignals.length - 1] == bytes32(ACL_POOL_ADMIN_ROLE);
            } else if (_isEqual(_poolRoleType, "permit")) {
                validPoolRole = publicSignals[publicSignals.length - 1] == bytes32(ACL_POOL_PERMIT_ROLE);
            } else {
                revert("Invalid pool role type");
            }
        }
        bool validChainId = _checkForChainId ? publicSignals[0] == bytes32(_chainId) : true;
        r = validPoolRole && validChainId;
    }

    function enablePoolRoleCheck(
        bool enable,
        string memory type_
    ) external {
        if (enable) {
            require(
                _isEqual(type_, "full") || _isEqual(type_, "permit"), 
                "type_ must be 'full' or 'permit'"
            );
            _poolRoleType = type_;
            _checkForPoolRole = true;
        } else {
            _poolRoleType = "";
            _checkForPoolRole = false;
        }
    }

    function enableChainIdCheck(
        bool enable,
        uint256 chainId
    ) external {
        _checkForChainId = enable;
        _chainId = enable ? chainId : block.chainid;
    }

    function _isEqual(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}