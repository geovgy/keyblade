// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Test, console} from "forge-std/Test.sol";
import {IndexedMerkleTree, IndexedMerkleTreeLib} from "../../../src/utils/libraries/IndexedMerkleTree.sol";
import {Poseidon2HashLib} from "../../../src/utils/libraries/Poseidon2HashLib.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

contract IndexedMerkleTreeTest is Test {
    using IndexedMerkleTreeLib for IndexedMerkleTree;
    using Poseidon2HashLib for address;

    address internal poseidon2;
    IndexedMerkleTree internal tree;

    uint256 internal constant DEPTH = 32;

    function setUp() public {
        poseidon2 = address(new Poseidon2Yul_BN254());
    }

    function insert(uint256 key, uint256 value) external {
        tree.insert(key, value);
    }

    function test_init() public {
        tree.init(poseidon2, DEPTH);
        assertEq(tree.root, 14809712463008457233891043966654826926909229366582488672652099303846753427764);
    }

    function test_insert() public {
        tree.init(poseidon2, DEPTH);

        tree.insert(1, 1);
        assertEq(
            tree.root,
            5948006955847191620113266169163947274965863955231850979523349871769094127865,
            "Invalid root after inserting 1, 1"
        );

        tree.insert(2, 2);
        assertEq(
            tree.root,
            7346610513099268552303281777369545286756370696080196489976943887464027364946,
            "Invalid root after inserting 2, 2"
        );

        tree.insert(10, 20);
        assertEq(
            tree.root,
            15626486357390038552677253029126776088777868323846833361184319210488585481845,
            "Invalid root after inserting 10, 20"
        );

        tree.insert(6, 10);
        assertEq(
            tree.root,
            4007562245710124979459307676238324531117099178390077405621145064161009223005,
            "Invalid root after inserting 6, 10"
        );
    }

    function test_insertRejectsDuplicateKey() public {
        tree.init(poseidon2, DEPTH);
        tree.insert(1, 1);
        tree.insert(10, 20);
        tree.insert(20, 30);
        uint256 root = tree.root;
        vm.expectRevert("IndexedMerkleTree: new node next key must be greater than previous node next key or be 0");
        this.insert(10, 100);
        assertEq(tree.root, root);
        assertEq(tree.numOfLeaves, 4);
        assertEq(tree.nodes[2].value, 20);
    }

    function test_insertRejectsSentinelKey() public {
        tree.init(poseidon2, DEPTH);
        vm.expectRevert("IndexedMerkleTree: new node key must be greater than previous node key");
        this.insert(0, 1);
    }
}
