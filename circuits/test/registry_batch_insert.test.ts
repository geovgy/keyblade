/// <reference types="bun" />
import { describe, test, expect } from "bun:test";
import { type CompiledCircuit } from "@noir-lang/noir_js";
import registry_batch_insert_circuit from "../circuits/main/registry_batch_insert/target/registry_batch_insert.json"
import { createPublicClient, http, pad, parseAbi, toHex } from "viem";
import { foundry } from "viem/chains";
import { Prover } from "../src/prover-og";
import { IMT } from "@zk-kit/imt";
import { imtLeafHasher, zeroValue } from "../src/utils/merkle";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { IndexedMerkleTree } from "indexed-merkle-tree";

// Note:
// Please ensure you are using the correct versions for nargo and the proving backend.
// CLI versions:
// nargo: 1.0.0-beta.1
// noirc: 1.0.0-beta.1+03b58fa2dfcc8acc8cf5198b1b23b55676fbdb02
// bb: 0.66.0
// NPM dependencies:
// - @aztec/bb.js@0.67.0
// - @noir-lang/noir_js@1.0.0-beta.1

function calculateNewSubtrees(tree: IMT, leaf: bigint, lastSubtrees: bigint[][]) {
  let index = tree.leaves.length;
  let hash = leaf;
  for (let i=0; i<tree.depth; i++) {
      if (index % 2 == 0) {
          lastSubtrees[i] = [hash, BigInt(tree.zeroes[i])];
      } else {
          lastSubtrees[i][1] = hash;
      }
      hash = poseidon2Hash(lastSubtrees[i]);
      index >>= 1;
  }
  return lastSubtrees;
}

function calculateSubtreeHash(subtrees: bigint[][]) {
  const nodeHashes: bigint[] = [];
  for(let i=0; i<subtrees.length; i++) {
      nodeHashes.push(poseidon2Hash(subtrees[i]));
  }
  return poseidon2Hash(nodeHashes)
}

function calculateZeroHash(initZero: bigint, zeroes: bigint[]) {
  let zeroHash = initZero;
  for (let i=0; i<zeroes.length; i++) {
    zeroHash = poseidon2Hash([zeroHash, zeroes[i]]);
  }
  return zeroHash;
}

const VERIFY_ONCHAIN = false
const VERIFIER_ADDRESS = "0x5FbDB2315678afecb367f032d93F642f64180aa3"

const depth = 32
const leafBatchSize = 8


describe("registry batch insertion circuit", () => {
  test("generates and verifies a valid proof", async () => {
    const initZero = zeroValue(0)
    const merkleTree = new IMT(imtLeafHasher, depth, initZero, 2)
    
    const registryNewLeaves = Array.from({ length: leafBatchSize }, () => {
      return '0x12345678901234567890'
    })
    
    
    const nullifierTree = new IndexedMerkleTree(poseidon2Hash)
    
    const nullifierLeaves = Array(leafBatchSize).fill(0).map((_, i) => ({
      key: BigInt(i + 1),
      value: BigInt((i + 1) * 2)
    }))
    
    const batchInsertionProof = nullifierTree.insertBatch(nullifierLeaves)
    
    const inputs = {
      registry_new_leaves: registryNewLeaves,
      registry_leaves_length: 0,
      registry_init_zero: initZero.toString(),
      registry_last_subtrees: Array.from({ length: merkleTree.depth }, () => Array(2).fill("0")),
      registry_zeroes: merkleTree.zeroes.map(z => z.toString()),
      nullifier_root_before: batchInsertionProof.rootBefore.toString(),
      nullifier_root_after: batchInsertionProof.rootAfter.toString(),
      nullifier_start_index: batchInsertionProof.insertionIdx.toString(),
      nullifier_og_leaves_length: batchInsertionProof.ogLeaves.length,
      nullifier_og_leaves: batchInsertionProof.ogLeaves.map(x => ({
        leafIdx: x.leafIdx,
        leafKey: x.leaf.key.toString(),
        leafNextIdx: x.leaf.nextIdx.toString(),
        leafNextKey: x.leaf.nextKey.toString(),
        leafValue: x.leaf.value.toString(),
        root: x.root.toString(),
        siblings: x.siblings.map(s => s.toString()).concat(Array(merkleTree.depth * 2 - x.siblings.length).fill("0"))
      })).concat(Array(leafBatchSize - batchInsertionProof.ogLeaves.length).fill({
        leafIdx: 0,
        leafKey: "0",
        leafNextIdx: "0",
        leafNextKey: "0",
        leafValue: "0",
        root: "0",
        siblings: Array(merkleTree.depth * 2).fill("0")
      })),
      nullifier_prev_leaves: batchInsertionProof.prevLeaves.map(x => ({
        leafIdx: x.leafIdx,
        leafKey: x.leaf.key.toString(),
        leafNextIdx: x.leaf.nextIdx.toString(),
        leafNextKey: x.leaf.nextKey.toString(),
        leafValue: x.leaf.value.toString(),
        root: x.root.toString(),
        siblings: x.siblings.map(s => s.toString()).concat(Array(merkleTree.depth * 2 - x.siblings.length).fill("0"))
      })),
      nullifier_new_leaves: batchInsertionProof.newLeaves.map(x => ({
        leafIdx: x.leafIdx,
        leafKey: x.leaf.key.toString(),
        leafNextIdx: x.leaf.nextIdx.toString(),
        leafNextKey: x.leaf.nextKey.toString(),
        leafValue: x.leaf.value.toString(),
        root: x.root.toString(),
        siblings: x.siblings.map(s => s.toString()).concat(Array(merkleTree.depth * 2 - x.siblings.length).fill("0"))
      })),
    }

    const prover = new Prover(registry_batch_insert_circuit as CompiledCircuit)
    console.time('prove')
    const proof = await prover.prove(inputs, { keccak: true })
    console.timeEnd('prove')
    expect(proof.publicInputs.length).toBeGreaterThan(0)

    console.time('verify')
    const verified = await prover.verify(proof, { keccak: true })
    console.timeEnd('verify')
    expect(verified).toBe(true)

    const oldLastSubtreesHash = calculateSubtreeHash(inputs.registry_last_subtrees.map(l => l.map(BigInt)))
    let newLastSubtrees = inputs.registry_last_subtrees.map(l => l.map(BigInt))
    inputs.registry_new_leaves.forEach(leaf => {
      newLastSubtrees = calculateNewSubtrees(merkleTree, BigInt(leaf), newLastSubtrees)
      merkleTree.insert(BigInt(leaf))
    })
    const newLastSubtreesHash = calculateSubtreeHash(newLastSubtrees.map(l => l.map(BigInt)))

    expect(inputs.registry_new_leaves.every((leaf, i) => pad(leaf as `0x${string}`, { size: 32 }) === proof.publicInputs[i])).toBe(true)
    expect(Number(proof.publicInputs[8])).toBe(0)
    expect(toHex(initZero, { size: 32 })).toBe(proof.publicInputs[9] as `0x${string}`)
    expect(toHex(batchInsertionProof.rootBefore, { size: 32 })).toBe(proof.publicInputs[10] as `0x${string}`)
    expect(toHex(batchInsertionProof.rootAfter, { size: 32 })).toBe(proof.publicInputs[11] as `0x${string}`)
    expect(Number(proof.publicInputs[12])).toBe(batchInsertionProof.insertionIdx)
    expect(toHex(merkleTree.root, { size: 32 })).toBe(proof.publicInputs[13] as `0x${string}`)
    expect(Number(proof.publicInputs[14])).toBe(inputs.registry_new_leaves.length)
    expect(toHex(calculateZeroHash(initZero, inputs.registry_zeroes.map(BigInt)), { size: 32 })).toBe(proof.publicInputs[15] as `0x${string}`)
    expect(toHex(oldLastSubtreesHash, { size: 32 })).toBe(proof.publicInputs[16] as `0x${string}`)
    expect(toHex(newLastSubtreesHash, { size: 32 })).toBe(proof.publicInputs[17] as `0x${string}`)
    expect(newLastSubtrees.every((subtree, i) => subtree.every((value, j) => toHex(value, { size: 32 }) === proof.publicInputs[18 + i * 2 + j]))).toBe(true)
    expect(inputs.nullifier_new_leaves.every((leaf, i) => toHex(poseidon2Hash([BigInt(leaf.leafKey), BigInt(leaf.leafNextIdx), BigInt(leaf.leafNextKey), BigInt(leaf.leafValue)]), { size: 32 }) === proof.publicInputs[18 + i + inputs.registry_last_subtrees.length * 2])).toBe(true)
    expect(inputs.nullifier_prev_leaves.every((leaf, i) => toHex(poseidon2Hash([BigInt(leaf.leafKey), BigInt(leaf.leafNextIdx), BigInt(leaf.leafNextKey), BigInt(leaf.leafValue)]), { size: 32 }) === proof.publicInputs[18 + i + inputs.registry_last_subtrees.length * 2 + inputs.nullifier_new_leaves.length])).toBe(true)

    if (VERIFY_ONCHAIN) {
      const client = createPublicClient({
        chain: foundry,
        transport: http(foundry.rpcUrls.default.http[0])
      })
      const verifiedOnchain = await client.readContract({
        address: VERIFIER_ADDRESS,
        abi: parseAbi([
          'error ProofLengthWrong()',
          'error PublicInputsLengthWrong()',
          'error SumcheckFailed()',
          'error ShpleminiFailed()',
          'function verify(bytes calldata _proof, bytes32[] calldata _publicInputs) external view returns (bool)'
        ]),
        functionName: 'verify',
        args: [
          toHex(proof.proof.slice(4)),
          proof.publicInputs as `0x${string}`[]
        ]
      })
      expect(verifiedOnchain).toBe(true)
    }
  }, { timeout: 30_000 })
})