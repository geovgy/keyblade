// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import "forge-std/Test.sol";
import {IERC20} from  "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Field} from "poseidon2-evm/bn254/solidity/Field.sol";
import {Constants} from "./Constants.sol";
import {IAccountRegistry} from "../../src/core/interfaces/IAccountRegistry.sol";
import {IWRAPPED} from "../../src/utils/interfaces/IWRAPPED.sol";
import {Poseidon2Lib} from "../../src/utils/libraries/Poseidon2Lib.sol";
import {BinaryIMT} from "../../src/utils/libraries/imt/BinaryIMT.sol";
import {BinaryIMTData} from "../../src/utils/libraries/imt/InternalBinaryIMT.sol";
import {FullBinaryIMT, FullBinaryIMTData} from "../../src/utils/libraries/FullBinaryIMT.sol";
import "../../src/core/types/StealthPoolTypes.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

abstract contract BaseTest is Test, Constants {
    using BinaryIMT for BinaryIMTData;
    using FullBinaryIMT for FullBinaryIMTData;

    uint8 internal constant REGISTRY_TREE_DEPTH = 32;
    uint8 internal constant COMMITMENT_TREE_DEPTH = 20;

    mapping(uint256 treeNumber => FullBinaryIMTData) internal _mockRegistryTrees;
    mapping(uint256 treeNumber => BinaryIMTData) internal _mockCommitmentTrees;

    uint256 internal AUTHORIZER_PRIVATE_KEY = uint256(keccak256("authorizer"));

    IWRAPPED internal WETH;
    address internal POSEIDON2;

    function _getWithdrawalId(
        UTXORequest calldata request
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                request.chainId,
                request.joinSplits
            )
        );
    }

    // Helper function to sign a message
    function _signMessage(uint256 privateKey, bytes32 messageHash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, messageHash);
        return abi.encodePacked(r, s, v);
    }

    function _dealWeth(address to, uint256 amount) internal {
        vm.deal(to, amount);
        if (to == address(this)) {
            WETH.deposit{value: amount}();
        } else {
            vm.prank(to);
            WETH.deposit{value: amount}();
        }
    }

    function _toAccountHash(
        address account,
        uint256 blinding
    ) internal pure returns (uint256) {
        return Field.toUint256(_toAccountHashField(account, blinding));
    }

    function _toAccountHashField(
        address account,
        uint256 blinding
    ) internal pure returns (Field.Type) {
        return Poseidon2Lib.hash([
            Field.toField(account), 
            Field.toFieldUnchecked(blinding)
        ]);
    }

    function _toZeroValue(uint256 value) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(value))) >> 8;
    }

    function _initMockCommitmentTree(uint256 treeNumber) internal {
        _mockCommitmentTrees[treeNumber].init(COMMITMENT_TREE_DEPTH, _toZeroValue(treeNumber));
    }

    function _initMockRegistryTree(uint256 treeNumber) internal {
        _mockRegistryTrees[treeNumber].init(POSEIDON2, REGISTRY_TREE_DEPTH, _toZeroValue(treeNumber));
    }

    function _insertMockCommitmentLeaf(uint256 treeNumber, uint256 leaf) internal {
        _mockCommitmentTrees[treeNumber].insert(leaf);
    }

    function _insertMockRegistryLeaf(uint256 treeNumber, uint256 leaf) internal {
        _mockRegistryTrees[treeNumber].insert(POSEIDON2, leaf);
    }

    function _updateMockRegistryLeaf(uint256 treeNumber, uint256 index, uint256 newLeaf) internal {
        _mockRegistryTrees[treeNumber].update(POSEIDON2, index, newLeaf);
    }
}
