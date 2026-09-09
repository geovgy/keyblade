// SPDX-License-Identifier: MIT

pragma solidity >=0.8.8;

import {Field} from "poseidon2-evm/bn254/solidity/Field.sol";
import {Poseidon2Lib} from "./libraries/Poseidon2Lib.sol";

interface IPoseidon2 {
    function hash(uint256[2] calldata input) external pure returns (uint256);
    function hash(uint256[4] calldata input) external pure returns (uint256);
    function hash(uint256[5] calldata input) external pure returns (uint256);
    function hash(uint256[6] calldata input) external pure returns (uint256);
    function hash(uint256[] calldata input) external pure returns (uint256);
    function hashField(Field.Type[2] calldata input) external pure returns (Field.Type);
    function hashField(Field.Type[4] calldata input) external pure returns (Field.Type);
    function hashField(Field.Type[5] calldata input) external pure returns (Field.Type);
    function hashField(Field.Type[6] calldata input) external pure returns (Field.Type);
    function hashField(Field.Type[] calldata input) external pure returns (Field.Type);
}

contract Poseidon2 is IPoseidon2 {
    using Field for *;

    function hash(uint256[2] calldata input) public pure returns (uint256) {
        return Field.toUint256(Poseidon2Lib.hash([Field.toFieldUnchecked(input[0]), Field.toFieldUnchecked(input[1])]));
    }

    function hash(uint256[4] calldata input) public pure returns (uint256) {
        return Field.toUint256(Poseidon2Lib.hash([Field.toFieldUnchecked(input[0]), Field.toFieldUnchecked(input[1]), Field.toFieldUnchecked(input[2]), Field.toFieldUnchecked(input[3])]));
    }

    function hash(uint256[5] calldata input) public pure returns (uint256) {
        return Field.toUint256(Poseidon2Lib.hash([Field.toFieldUnchecked(input[0]), Field.toFieldUnchecked(input[1]), Field.toFieldUnchecked(input[2]), Field.toFieldUnchecked(input[3]), Field.toFieldUnchecked(input[4])]));
    }

    function hash(uint256[6] calldata input) public pure returns (uint256) {
        return Field.toUint256(
            Poseidon2Lib.hash([
                Field.toFieldUnchecked(input[0]), 
                Field.toFieldUnchecked(input[1]), 
                Field.toFieldUnchecked(input[2]), 
                Field.toFieldUnchecked(input[3]), 
                Field.toFieldUnchecked(input[4]), 
                Field.toFieldUnchecked(input[5])
            ])
        );
    }

    function hash(uint256[] calldata input) public pure returns (uint256) {
        Field.Type[] memory inputFields = new Field.Type[](input.length);
        assembly {
            let inputPtr := input.offset
            let inputFieldsPtr := add(inputFields, 0x20)
            let length := mul(input.length, 0x20)
            calldatacopy(inputFieldsPtr, inputPtr, length)
        }
        return Field.toUint256(Poseidon2Lib.hash(inputFields));
    }

    function hashField(Field.Type[2] calldata input) public pure returns (Field.Type) {
        return Poseidon2Lib.hash(input);
    }

    function hashField(Field.Type[4] calldata input) public pure returns (Field.Type) {
        return Poseidon2Lib.hash(input);
    }

    function hashField(Field.Type[5] calldata input) public pure returns (Field.Type) {
        return Poseidon2Lib.hash(input);
    }

    function hashField(Field.Type[6] calldata input) public pure returns (Field.Type) {
        return Poseidon2Lib.hash(input);
    }

    function hashField(Field.Type[] calldata input) public pure returns (Field.Type) {
        return Poseidon2Lib.hash(input, input.length, false);
    }

    function hash(Field.Type[] calldata input, uint256 std_input_length, bool is_variable_length)
        public
        pure
        returns (Field.Type)
    {
        return Poseidon2Lib.hash(input, std_input_length, is_variable_length);
    }
}
