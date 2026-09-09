import { IMT } from "@zk-kit/imt";
import { type LeanIMTMerkleProof } from "@zk-kit/lean-imt";
import { zeroValue } from "./utils/merkle";
import { Hex, hexToBigInt, type Address } from "viem";
import { imtLeafHasher } from "./utils/merkle";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import SparseMerkleTree from "./sparse-merkle-tree";
import { IndexedMerkleTree } from "indexed-merkle-tree";

export interface RegistryMember {
  address: Address;
  root: bigint;
}

export interface RegistryNullifier {
  accountAddress: Address;
  accountRoot: bigint;
  registryIndex: bigint;
  registryLeaf: bigint;
}

export function getRegistryLeaf(address: Address, root: bigint): bigint {
  return poseidon2Hash([hexToBigInt(address), root]);
}

export function getRegistryNullifier(accountAddress: Address, accountRoot: bigint, registryIndex: bigint, registryLeaf: bigint): bigint {
  return poseidon2Hash([hexToBigInt(accountAddress), accountRoot, registryIndex, registryLeaf]);
}

export function getExclusionProof(smt: SparseMerkleTree, key: bigint | Hex) {
  const proof = smt.createProof(key)
  if (proof.membership) {
    throw new Error("Key has membership in tree")
  }
  return {
    root: proof.root.toString(),
    matching_entry: [proof.matchingEntry?.[0]?.toString() ?? '0', proof.matchingEntry?.[1]?.toString() ?? '0'],
    index: key.toString(),
    siblings: Array(254 - proof.siblings.length).fill('0').concat(proof.siblings.map(s => s.toString()).reverse()),
    siblings_length: proof.siblings.length,
  }
}

export class Registry {
  public merkleTree: IMT;
  private MAX_DEPTH: number = 32;

  constructor(treeNumber: number, accounts?: RegistryMember[]) {
    this.merkleTree = new IMT(
      imtLeafHasher, 
      this.MAX_DEPTH, 
      zeroValue(treeNumber), 
      2,
      accounts?.map(a => getRegistryLeaf(a.address, a.root))
    );
  }

  getMerkleProofOf(account: RegistryMember): LeanIMTMerkleProof<string> {
    const leaf = getRegistryLeaf(account.address, account.root);
    const proof = this.merkleTree.createProof(this.merkleTree.indexOf(leaf));
    return {
      root: proof.root.toString(),
      leaf: proof.leaf.toString(),
      index: proof.leafIndex,
      siblings: proof.siblings.map(s => Array.isArray(s) ? s[0].toString() : s.toString()),
    }
  }
}

export class RegistryNullifierTree {
  public tree: IndexedMerkleTree;

  constructor() {
    this.tree = new IndexedMerkleTree(imtLeafHasher);
  }

  addNullifier(nullifier: RegistryNullifier) {
    const nullifierLeaf = getRegistryNullifier(nullifier.accountAddress, nullifier.accountRoot, nullifier.registryIndex, nullifier.registryLeaf);
    this.tree.insert(nullifierLeaf, nullifierLeaf);
  }

  getNullifierProof(nullifier: RegistryNullifier) {
    const nullifierKey = getRegistryNullifier(nullifier.accountAddress, nullifier.accountRoot, nullifier.registryIndex, nullifier.registryLeaf);
    return this.tree.generateExclusionProof(nullifierKey);
  }
}