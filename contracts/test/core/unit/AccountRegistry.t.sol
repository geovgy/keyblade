// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import "forge-std/Test.sol";
import "../../../src/core/AccountRegistry.sol";
import "../../../src/core/types/AccountRegistryTypes.sol";
import {IVerifier} from "../../../src/verifiers/interfaces/IVerifier.sol";
import {BinaryIMTData, BinaryIMTLib} from "../../../src/utils/libraries/imt/BinaryIMTLib.sol";
import {FullBinaryIMTData, FullBinaryIMT} from "../../../src/utils/libraries/FullBinaryIMT.sol";
import {MockBinaryIMT, MockBinaryIMTData} from "../../utils/libraries/MockBinaryIMT.sol";
import {MockCrossL2Prover} from "../../utils/mocks/MockCrossL2Prover.sol";
import {Field} from "poseidon2-evm/bn254/solidity/Field.sol";
import {Poseidon2Lib} from "../../../src/utils/libraries/Poseidon2Lib.sol";
import {BaseTest} from "../../utils/BaseTest.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {HuffDeployer} from "foundry-huff/HuffDeployer.sol";
import {MockVerifier} from "../../utils/mocks/MockVerifier.sol";
import {Poseidon2HashLib} from "../../../src/utils/libraries/Poseidon2HashLib.sol";
import {IndexedMerkleTreeLib, IndexedMerkleTree, Node} from "../../../src/utils/libraries/IndexedMerkleTree.sol";

contract AccountRegistryTest is BaseTest {
    using BinaryIMTLib for BinaryIMTData;
    using FullBinaryIMT for FullBinaryIMTData;
    using MockBinaryIMT for MockBinaryIMTData;
    using Poseidon2HashLib for address;
    using IndexedMerkleTreeLib for IndexedMerkleTree;

    AccountRegistry public registry;
    MockCrossL2Prover public mockCrossL2Prover;
    MockVerifier public mockVerifier;
    address public poseidon2;

    uint64 sourceChainId;
    uint256 destinationChainFork;
    string destinationChainRpcUrl = "https://base-rpc.publicnode.com";

    MockBinaryIMTData public tree;
    IndexedMerkleTree public nullifierTree;

    uint256 internal constant zeroValue =
        uint256(keccak256(abi.encodePacked(uint256(0)))) >> 8;
    uint8 internal constant treeDepth = 32;

    bytes internal dummyProof = bytes("");

    uint256 internal acc_root =
        6152118425330287268999544016062528048765495943994355840439245142351018242006;
    bytes32 internal message = bytes32(uint256(1));
    uint256 internal role = ACCOUNT_ROLE_SPENDER;
    bytes32 outputHash =
        bytes32(uint256(11734723109018794264079830338391905211571038755853496545939692565300073942038));

    FullBinaryIMTData internal testTree;
    MockBinaryIMTData internal testTree2;
    MockBinaryIMTData internal testTree3;
    uint256[] testLeaves = [
        8364436727672886244472820564518339522620002888168764738445303938191298790113,
        16751107779021501780603398026394044685454669568335610708773097898077153356476,
        15476010890231115253461813021705934288800741835839664953351398009594931247692,
        1281112836489085008560988017915111490160118295414136547568587034860565235104,
        11830885128402277745420146924782378918048013413724390297683402563113716536631,
        15101581943112877093862301509705833540192241721156873547378827004757650078352,
        16879183812736370670114884605397799778921432656804815414842178722827119895192,
        17613029722386726320393451223074802793905231061712202091936272799820493371271,
        322984017246942775337804347683490141126901659165762447619070933241691792029,
        16733238256333773137102489454566587383161609659856812943253066695664523784503,
        9061187353331043062542726011195603536861397104710609501019533047920330949839,
        15691507591858980121929245259226584183541272436878598443951194388890200390174
    ];

    function _poseidon2Hash_2(
        address account,
        uint256 merkleRoot
    ) internal pure returns (uint256) {
        return Field.toUint256(
            Poseidon2Lib.hash([
                Field.toField(account),
                Field.toFieldUnchecked(merkleRoot)
            ])
        );
        // return poseidon2.hash_2(uint256(uint160(account)), merkleRoot);
    }

    function setUp() public {
        sourceChainId = uint64(block.chainid);
        destinationChainFork = vm.createFork(destinationChainRpcUrl);
        mockCrossL2Prover = new MockCrossL2Prover();
        // poseidon2 = address(new Poseidon2Yul());
        poseidon2 = HuffDeployer.deploy("../lib/poseidon2-evm/src/bn254/huff/Poseidon2");
        mockVerifier = new MockVerifier();
        uint256[] memory batchSizes = new uint256[](2);
        batchSizes[0] = 4;
        batchSizes[1] = 8;
        IVerifier[] memory batchVerifiers = new IVerifier[](2);
        batchVerifiers[0] = IVerifier(address(mockVerifier));
        batchVerifiers[1] = IVerifier(address(mockVerifier));
        registry = new AccountRegistry(
            poseidon2, 
            mockCrossL2Prover,
            IVerifier(address(mockVerifier)),
            batchSizes,
            batchVerifiers
        );
        vm.makePersistent(address(registry));
        vm.makePersistent(address(mockCrossL2Prover));
        vm.makePersistent(address(mockVerifier));

        vm.warp(block.timestamp + 100000);
    }

    function test_broadcastRoots() public {
        (uint256 treeNumber, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        vm.expectEmit();
        emit AccountRegistry.RootsUpdated(treeNumber, registryRoot, nullifierRoot, sourceChainId, block.timestamp);
        registry.broadcastRoots(treeNumber);
    }

    function test_setAccountNow() public {
        uint256 hashedAccountAndKeystoreRoot = 123456;
        uint256 nullifier = poseidon2.hash([uint256(uint160(address(this))), 123456]);
        uint256 nullifierHash = poseidon2.hash([uint256(uint160(address(this))), 123456, nullifier]);
        (, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        AccountEntry memory entry = AccountEntry({
            role: 2,
            treeNumber: 0,
            registryRoot: registryRoot,
            nullifierRoot: nullifierRoot,
            authRegistryRoot: registryRoot,
            authNullifierRoot: nullifierRoot,
            registryLeaf: hashedAccountAndKeystoreRoot,
            updNullifier: nullifier,
            regNullifier: nullifierHash,
            timestamp: block.timestamp
        });
        bytes memory proof = bytes("");
        nullifierTree.init(poseidon2, treeDepth * 2);
        nullifierTree.insertAt(0, nullifier, nullifier);
        vm.expectEmit();
        emit AccountRegistry.RootsUpdated(
            0,
            hashedAccountAndKeystoreRoot,
            nullifierTree.root,
            block.chainid,
            block.timestamp
        );
        vm.expectEmit();
        emit AccountRegistry.AccountSet(
            0, 
            0,
            hashedAccountAndKeystoreRoot, 
            0,
            nullifier, 
            nullifierHash,
            false,
            0
        );
        // registry.setAccount(entry, proof, addToBatch);
        registry.setAccountNow(entry, proof, 0);

        assertEq(registry.batchOnlyDeadline(), 0, "Batch only deadline mismatch");
        
        vm.expectRevert("Nullifier hash already used");
        registry.setAccount(entry, proof);

        // Test nodes afterwards
        (,,Node[] memory nodes, ,) = registry.getNullifierTree(0);
        assertEq(nodes[0].key, 0, "Node 0 key mismatch");
        assertEq(nodes[0].nextIdx, 1, "Node 0 nextIdx mismatch");
        assertEq(nodes[0].nextKey, nullifier, "Node 0 nextKey mismatch");
        assertEq(nodes[0].value, 0, "Node 0 value mismatch");
        assertEq(nodes[1].key, nullifier, "Node 1 key mismatch");
        assertEq(nodes[1].nextIdx, 0, "Node 1 nextIdx mismatch");
        assertEq(nodes[1].nextKey, 0, "Node 1 nextKey mismatch");
        assertEq(nodes[1].value, nullifier, "Node 1 value mismatch");
    }

    function test_setAccountBatch() public {
        tree.init(treeDepth, zeroValue);
        nullifierTree.init(poseidon2, treeDepth * 2);
        nullifierTree.insertAt(0, 1, 1);

        bytes memory proof = bytes("");
        (, uint256 registryRoot, uint256 nullifierRoot) = registry.currentTrees();
        AccountEntry memory entry;
        AccountEntry[] memory batchEntries = new AccountEntry[](4);
        for (uint256 i; i < 4; i++) {
            uint256 hashedAccountAndKeystoreRoot = i + 1;
            uint256 nullifier = i + 2; // for simplifying indexed merkle tree batch insertion
            uint256 nullifierHash = poseidon2.hash([0, nullifier]);
            entry = AccountEntry({
                role: 2,
                treeNumber: 0,
                registryRoot: registryRoot,
                nullifierRoot: nullifierRoot,
                authRegistryRoot: registryRoot,
                authNullifierRoot: nullifierRoot,
                registryLeaf: hashedAccountAndKeystoreRoot,
                updNullifier: nullifier,
                regNullifier: nullifierHash,
                timestamp: block.timestamp
            });
            batchEntries[i] = entry;

            // Set mock tree leaves
            tree.insert(hashedAccountAndKeystoreRoot);
            nullifierTree.insert(nullifier, nullifier);
        }

        entry = AccountEntry({
            role: 2,
            treeNumber: 0,
            registryRoot: registryRoot,
            nullifierRoot: nullifierRoot,
            authRegistryRoot: registryRoot,
            authNullifierRoot: nullifierRoot,
            registryLeaf: 12345,
            updNullifier: 1,
            regNullifier: poseidon2.hash([uint256(10), 67890]),
            timestamp: block.timestamp
        });
        registry.setAccountNow(entry, proof, 0);
        assertEq(registry.batchOnlyDeadline(), 0, "Batch only deadline mismatch");

        vm.expectRevert("Nullifier hash already used");
        registry.setAccountNow(entry, proof, 0);

        uint256[] memory lowNullifierIndices = new uint256[](4);
        Node[] memory newNullifierNodes = new Node[](4);
        for (uint256 i; i < 4; i++) {
            lowNullifierIndices[i] = i + 1;
            newNullifierNodes[i] = nullifierTree.nodes[i + 2];
        }
        
        BatchInsertionEntry memory batch = BatchInsertionEntry({
            entries: batchEntries,
            lowNullifierIndices: lowNullifierIndices,
            newNullifierNodes: newNullifierNodes
        });

        for (uint256 i; i < 4; i++) {
            vm.expectEmit();
            emit AccountRegistry.AccountSet(
                0,
                i + 1,
                batchEntries[i].registryLeaf,
                0,
                batchEntries[i].updNullifier,
                batchEntries[i].regNullifier,
                true,
                1
            );
        }
        vm.expectEmit();
        emit AccountRegistry.BatchInsertion(0, 1, 4);
        registry.setAccountBatch(batch, proof);
    }

    function test_getNullifierTree() public {
        nullifierTree.init(poseidon2, treeDepth * 2);

        (uint256 root, uint256 depth, Node[] memory nodes, uint256[] memory leaves, uint256 numOfLeaves) = registry.getNullifierTree(0);
        assertEq(root, nullifierTree.root);
        assertEq(depth, nullifierTree.depth);
        assertEq(nodes.length, nullifierTree.numOfLeaves);
        assertEq(leaves.length, nullifierTree.numOfLeaves);
        assertEq(numOfLeaves, nullifierTree.numOfLeaves);

        // Update nullifier tree
        uint256 hashedAccountAndKeystoreRoot = 123456;
        uint256 nullifier = poseidon2.hash([uint256(uint160(address(this))), 123456]);
        uint256 nullifierHash = poseidon2.hash([uint256(uint160(address(this))), 123456, nullifier]);
        (,uint256 registryRoot,) = registry.currentTrees();
        AccountEntry memory entry = AccountEntry({
            role: 2,
            treeNumber: 0,
            registryRoot: registryRoot,
            nullifierRoot: root,
            authRegistryRoot: registryRoot,
            authNullifierRoot: root,
            registryLeaf: hashedAccountAndKeystoreRoot,
            updNullifier: nullifier,
            regNullifier: nullifierHash,
            timestamp: block.timestamp
        });
        registry.setAccountNow(entry, bytes(""), 0);
        nullifierTree.insertAt(0, nullifier, nullifier);

        (root, depth, nodes, leaves, numOfLeaves) = registry.getNullifierTree(0);
        assertEq(root, nullifierTree.root);
        assertEq(depth, nullifierTree.depth);
        assertEq(nodes.length, nullifierTree.numOfLeaves);
        assertEq(leaves.length, nullifierTree.numOfLeaves);
        assertEq(numOfLeaves, nullifierTree.numOfLeaves);
    }

    // function test_broadcastRegistryRoot() public {
    //     uint256 root = registry.currentRoot();
    //     vm.expectEmit();
    //     emit IAccountRegistry.RegistryRoot(0, root, sourceChainId, block.timestamp);
    //     registry.broadcastRegistryRoot(0);
    // }

    // function test_register() public {
    //     // As msg.sender
    //     Keystore memory data = Keystore({
    //         account: address(this),
    //         root: acc_root,
    //         nonce: 0
    //     });
    //     registry.register(data, bytes(""));
    //     (
    //         uint256 keystoreRoot,
    //         uint256 treeNumber,
    //         uint40 leafIndex
    //     ) = registry.keystoreOf(address(this));
    //     assertEq(keystoreRoot, acc_root);
    //     assertEq(treeNumber, 0);
    //     assertEq(leafIndex, 0);

    //     // As relayer
    //     vm.startPrank(vm.addr(1));
    //     data = Keystore({
    //         account: vm.addr(1),
    //         root: acc_root,
    //         nonce: 0
    //     });
    //     bytes32 hash = registry.mock_hashKeystore(data);
    //     (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash);
    //     bytes memory signature = abi.encodePacked(r, s, v); // note the order here is different from line above.
    //     vm.stopPrank();

    //     vm.prank(vm.addr(2));
    //     registry.register(data, signature);
    //     (
    //         keystoreRoot,
    //         treeNumber,
    //         leafIndex
    //     ) = registry.keystoreOf(vm.addr(1));
    //     assertEq(keystoreRoot, acc_root);
    //     assertEq(treeNumber, 0);
    //     assertEq(leafIndex, 1);
    // }

    // function test_register_reverts_on_invalid_keystore_root() public {
    //     vm.expectRevert(IAccountRegistry.MerkleRootCannotBeZero.selector);
    //     registry.register(0);

    //     vm.expectRevert("Keystore root is greater than SNARK_SCALAR_FIELD");
    //     registry.register(115792089237316195423570985008687907853269984665640564039457584007913129639934);
    // }

    // function test_update() public {
    //     address user = vm.addr(1);
    //     vm.prank(user);
    //     registry.register(1);
    //     (uint256 keystoreRoot,,) = registry.keystoreOf(user);
    //     assertEq(keystoreRoot, 1, "Keystore root mismatch (pre-update)");
    //     // uint256 oldLeaf = PoseidonT3.hash([uint256(uint160(address(this))), 1]);
    //     uint256 oldLeaf = _poseidon2Hash_2(user, 1);

    //     tree.init(treeDepth, zeroValue);
    //     tree.insert(oldLeaf);
    //     (uint256[] memory siblings, uint8[] memory indices) = tree.createProof(0);

    //     Keystore memory data = Keystore({
    //         account: user,
    //         root: acc_root,
    //         nonce: 1
    //     });
    //     vm.prank(user);
    //     registry.update(data, bytes(""));

    //     (keystoreRoot,,) = registry.keystoreOf(user);
    //     assertEq(keystoreRoot, acc_root, "Keystore root mismatch (post-update)");
    //     assertEq(registry.leaves().length, 1, "Leaves length mismatch");

    //     // uint256 newLeaf = PoseidonT3.hash(
    //     //     [uint256(uint160(address(this))), acc_root]
    //     // );
    //     uint256 newLeaf = _poseidon2Hash_2(user, acc_root);
    //     assertEq(registry.leaves()[0], newLeaf, "New leaf mismatch");

    //     tree.update(oldLeaf, newLeaf, siblings, indices);
    //     console.log("root:", registry.currentRoot());
    //     console.log("tree.root:", tree.root);
    //     assertEq(registry.currentRoot(), tree.root, "Current root mismatch");
    // }

    // function test_update_eip712() public {
    //     address user = vm.addr(1);
    //     vm.prank(user);
    //     registry.register(1);
    //     (uint256 keystoreRoot,,) = registry.keystoreOf(user);
    //     assertEq(keystoreRoot, 1, "Keystore root mismatch (pre-update)");
    //     // uint256 oldLeaf = PoseidonT3.hash([uint256(uint160(user)), 1]);
    //     uint256 oldLeaf = _poseidon2Hash_2(user, 1);

    //     tree.init(treeDepth, zeroValue);
    //     tree.insert(oldLeaf);
    //     (uint256[] memory siblings, uint8[] memory indices) = tree.createProof(0);

    //     vm.startPrank(user);
    //     Keystore memory data = Keystore({
    //         account: user,
    //         root: acc_root,
    //         nonce: 1
    //     });
    //     bytes32 hash = registry.mock_hashKeystore(data);
    //     (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash);
    //     bytes memory signature = abi.encodePacked(r, s, v); // note the order here is different from line above.
    //     vm.stopPrank();

    //     vm.prank(vm.addr(2));
    //     registry.update(data, signature);
    //     (keystoreRoot,,) = registry.keystoreOf(user);
    //     assertEq(keystoreRoot, acc_root, "Keystore root mismatch");
    //     assertEq(registry.leaves().length, 1, "Leaves length mismatch");

    //     // uint256 newLeaf = PoseidonT3.hash([uint256(uint160(user)), acc_root]);
    //     uint256 newLeaf = _poseidon2Hash_2(user, acc_root);
    //     assertEq(registry.leaves()[0], newLeaf, "New leaf mismatch");

    //     tree.update(oldLeaf, newLeaf, siblings, indices);
    //     console.log("root:", registry.currentRoot());
    //     console.log("tree.root:", tree.root);
    //     // Wrong hash result on node 12 when updating the tree
    //     // It is specifically when hashing the following two values:
    //     // children[0]: 982361776970436930449325483167850289085195231451142096790673437052367601114
    //     // children[1]: 16943585399874350777888337519798285561018261546346662986666751124093014561257
    //     // and leading to a different merkle root.
    //     // Poseidon2Yul in poseidon2-evm@v1.0.0 is the cause.
    //     // The correct hash result is: 3538356111840000341411801138867710301737223299647040988498402831020686518834
    //     // Yet, Poseidon2Yul in poseidon2-evm@v1.1.0 gives: 1993514732852270323035206300409713244992930218451054458421360897189498487067
    //     (,bytes memory hashData) = poseidon2.staticcall(abi.encode(982361776970436930449325483167850289085195231451142096790673437052367601114, 16943585399874350777888337519798285561018261546346662986666751124093014561257));
    //     uint256 result = abi.decode(hashData, (uint256));
    //     console.log("result:", result);
    //     assertEq(registry.currentRoot(), tree.root, "Current root mismatch");
    // }

    // function test_leaves() public {
    //     Keystore memory data = Keystore({
    //         account: address(this),
    //         root: acc_root,
    //         nonce: 0
    //     });
    //     registry.register(data, bytes(""));
    //     uint256[] memory leaves = registry.leaves();
    //     assertEq(leaves.length, 1);
    //     // uint256 leaf = PoseidonT3.hash(
    //     //     [uint256(uint160(address(this))), acc_root]
    //     // );
    //     uint256 leaf = _poseidon2Hash_2(address(this), acc_root);
    //     assertEq(leaves[0], leaf);
    // }

    // function test_exists() public {
    //     Keystore memory data = Keystore({
    //         account: address(this),
    //         root: acc_root,
    //         nonce: 0
    //     });
    //     registry.register(data, bytes(""));
    //     bool r = registry.exists(address(this));
    //     assertTrue(r);
    // }

    // function test_nonceOf() public {
    //     Keystore memory data = Keystore({
    //         account: address(this),
    //         root: acc_root,
    //         nonce: 0
    //     });
    //     registry.register(data, bytes(""));
    //     uint256 nonce = registry.nonceOf(address(this));
    //     assertEq(nonce, 1);
    // }

    // function test_isValidRoot() public {
    //     uint256 root = registry.currentRoot();
    //     Keystore memory data = Keystore({
    //         account: address(this),
    //         root: acc_root,
    //         nonce: 0
    //     });
    //     registry.register(data, bytes(""));

    //     // isValidRoot(uint256 treeNumber, uint256 root)
    //     bool valid = registry.isValidRoot(0, root);
    //     assertTrue(valid);

    //     vm.warp(block.timestamp + registry.ROOT_VALIDITY_DURATION());

    //     // isValidRoot(uint256 treeNumber, uint256 root)
    //     valid = registry.isValidRoot(0, root);
    //     assertFalse(valid);
    // }

    // function test_isValidRoot_crossChain() public {
    //     vm.warp(1000000);

    //     uint256 root = registry.currentRoot();

    //     vm.selectFork(destinationChainFork);
    //     mockCrossL2Prover.setValidateEventReturn(
    //         uint32(sourceChainId),
    //         address(registry),
    //         bytes.concat(
    //             keccak256("RegistryRoot(uint256,uint256,uint64,uint256)"),
    //             bytes32(0),
    //             bytes32(root)
    //         ),
    //         abi.encode(sourceChainId, block.timestamp),
    //         true
    //     );

    //     (bool valid, string memory reason) = registry.isValidRoot(
    //         0, 
    //         root, 
    //         sourceChainId, 
    //         MOCK_CROSS_L2_PROOF
    //     );
    //     assertTrue(valid);
    //     assertEq(reason, "");

    //     skip(registry.ROOT_VALIDITY_DURATION() + 1);

    //     (valid, reason) = registry.isValidRoot(0, root, sourceChainId, MOCK_CROSS_L2_PROOF);
    //     assertFalse(valid);
    //     assertEq(reason, "Invalid timestamp");
    // }

    // function test_verifyInRegistry() public {
    //     Keystore memory data = Keystore({
    //         account: address(this),
    //         root: acc_root,
    //         nonce: 0
    //     });
    //     registry.register(data, bytes(""));

    //     uint256 root = registry.currentRoot();
    //     RegistrySignals memory signals = RegistrySignals({
    //         root: root,
    //         treeNumber: 0,
    //         sourceChainId: sourceChainId,
    //         proof: bytes("")
    //     });
        
    //     // Verify on source chain
    //     bool r = registry.verifyInRegistry(
    //         signals,
    //         message,
    //         outputHash,
    //         dummyProof
    //     );
    //     assertTrue(r);

    //     // Verify on non-source chain
    //     vm.selectFork(destinationChainFork);
    //     mockCrossL2Prover.setValidateEventReturn(
    //         uint32(sourceChainId),
    //         address(registry),
    //         bytes.concat(
    //             keccak256("RegistryRoot(uint256,uint256,uint64,uint256)"),
    //             bytes32(0),
    //             bytes32(root)
    //         ),
    //         abi.encode(sourceChainId, block.timestamp),
    //         true
    //     );

    //     r = registry.verifyInRegistry(
    //         signals,
    //         message,
    //         outputHash,
    //         dummyProof
    //     );
    //     assertTrue(r);
    // }

    // function test_verifyInRegistryWithRole() public {
    //     Keystore memory data = Keystore({
    //         account: address(this),
    //         root: acc_root,
    //         nonce: 0
    //     });
    //     registry.register(data, bytes(""));

    //     uint256 root = registry.currentRoot();
    //     RegistrySignals memory signals = RegistrySignals({
    //         root: root,
    //         treeNumber: 0,
    //         sourceChainId: sourceChainId,
    //         proof: bytes("")
    //     });

    //     // Verify on source chain
    //     bool r = registry.verifyInRegistryWithRole(
    //         signals,
    //         message,
    //         role,
    //         outputHash,
    //         dummyProof
    //     );
    //     assertTrue(r);

    //     // Verify on non-source chain
    //     vm.selectFork(destinationChainFork);
    //     mockCrossL2Prover.setValidateEventReturn(
    //         uint32(sourceChainId),
    //         address(registry),
    //         bytes.concat(
    //             keccak256("RegistryRoot(uint256,uint256,uint64,uint256)"),
    //             bytes32(0),
    //             bytes32(root)
    //         ),
    //         abi.encode(sourceChainId, block.timestamp),
    //         true
    //     );

    //     r = registry.verifyInRegistryWithRole(
    //         signals,
    //         message,
    //         role,
    //         outputHash,
    //         dummyProof
    //     );
    //     assertTrue(r);
    // }

    // function test_verifyInRegistryWithAddressAndRole() public {
    //     Keystore memory data = Keystore({
    //         account: address(this),
    //         root: acc_root,
    //         nonce: 0
    //     });
    //     registry.register(data, bytes(""));

    //     uint256 root = registry.currentRoot();
    //     RegistrySignals memory signals = RegistrySignals({
    //         root: root,
    //         treeNumber: 0,
    //         sourceChainId: sourceChainId,
    //         proof: bytes("")
    //     });

    //     // Verify on source chain
    //     bool r = registry.verifyInRegistryWithAddressAndRole(
    //         signals,
    //         message,
    //         address(this),
    //         role,
    //         outputHash,
    //         dummyProof
    //     );
    //     assertTrue(r);

    //     // Verify on non-source chain
    //     vm.selectFork(destinationChainFork);
    //     mockCrossL2Prover.setValidateEventReturn(
    //         uint32(sourceChainId),
    //         address(registry),
    //         bytes.concat(
    //             keccak256("RegistryRoot(uint256,uint256,uint64,uint256)"),
    //             bytes32(0),
    //             bytes32(root)
    //         ),
    //         abi.encode(sourceChainId, block.timestamp),
    //         true
    //     );

    //     r = registry.verifyInRegistryWithAddressAndRole(
    //         signals,
    //         message,
    //         address(this),
    //         role,
    //         outputHash,
    //         dummyProof
    //     );
    //     assertTrue(r);
    // }
}
