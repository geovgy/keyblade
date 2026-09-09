/// <reference types="bun" />
import { describe, test, expect } from "bun:test";
import { type CompiledCircuit } from "@noir-lang/noir_js";
import bulk_leaf_insertion_circuit from "../circuits/main/bulk_leaf_insertion/target/bulk_leaf_insertion.json"
import { createPublicClient, http, pad, parseAbi, toHex } from "viem";
import { foundry } from "viem/chains";
import { Prover } from "../src/prover-og";
import { IMT } from "@zk-kit/imt";
import { imtLeafHasher, zeroValue } from "../src/utils/merkle";
import { poseidon2Hash } from "@zkpassport/poseidon2";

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

const depth = 20
const leafBatchSize = 8

const initZero = zeroValue(0)
const merkleTree = new IMT(imtLeafHasher, depth, initZero, 2)

const leaves = Array.from({ length: leafBatchSize }, () => {
  return '0x12345678901234567890'
})

const inputs = {
  leaves,
  numberOfLeaves: 0,
  initZero: initZero.toString(),
  lastSubtrees: Array.from({ length: merkleTree.depth }, () => Array(2).fill(0)),
  zeroes: merkleTree.zeroes.map(z => z.toString())
}

describe("bulk leaf insertion circuit", () => {
  test("generates and verifies a valid proof", async () => {
    const prover = new Prover(bulk_leaf_insertion_circuit as CompiledCircuit)
    console.time('prove')
    const proof = await prover.prove(inputs, { keccak: true })
    console.timeEnd('prove')
    expect(proof.publicInputs.length).toBeGreaterThan(0)

    console.time('verify')
    const verified = await prover.verify(proof, { keccak: true })
    console.timeEnd('verify')
    expect(verified).toBe(true)

    const oldLastSubtreesHash = calculateSubtreeHash(inputs.lastSubtrees.map(l => l.map(BigInt)))
    let newLastSubtrees = inputs.lastSubtrees
    leaves.forEach(leaf => {
      newLastSubtrees = calculateNewSubtrees(merkleTree, BigInt(leaf), newLastSubtrees)
      merkleTree.insert(BigInt(leaf))
    })
    const newLastSubtreesHash = calculateSubtreeHash(newLastSubtrees.map(l => l.map(BigInt)))

    expect(leaves.every((leaf, i) => pad(leaf as `0x${string}`, { size: 32 }) === proof.publicInputs[i])).toBe(true)
    expect(Number(proof.publicInputs[8])).toBe(0)
    expect(toHex(initZero, { size: 32 })).toBe(proof.publicInputs[9] as `0x${string}`)
    expect(toHex(merkleTree.root, { size: 32 })).toBe(proof.publicInputs[10] as `0x${string}`)
    expect(Number(proof.publicInputs[11])).toBe(leaves.length)
    expect(toHex(calculateZeroHash(initZero, inputs.zeroes.map(BigInt)), { size: 32 })).toBe(proof.publicInputs[12] as `0x${string}`)
    expect(toHex(oldLastSubtreesHash, { size: 32 })).toBe(proof.publicInputs[13] as `0x${string}`)
    expect(toHex(newLastSubtreesHash, { size: 32 })).toBe(proof.publicInputs[14] as `0x${string}`)
    expect(inputs.lastSubtrees.every((subtree, i) => subtree.every((value, j) => toHex(value, { size: 32 }) === proof.publicInputs[15 + i * 2 + j]))).toBe(true)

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