import { type LeanIMTMerkleProof } from "@zk-kit/lean-imt";
import { IMT } from "@zk-kit/imt";
import { imtLeafHasher, zeroValue } from "./utils/merkle";
import { hexToBigInt, toHex, type Address } from "viem";
import { Signer } from "./signer";
import { poseidon2Hash } from "@zkpassport/poseidon2";

export class AccountKeystore {
  public address: Address;
  public chainId: number;
  public rawAddress: Address;
  public merkleTree: IMT;
  private MAX_DEPTH: number = 20;

  constructor(address: Address, chainId: number, signers?: Signer[]) {
    this.address = toHex(poseidon2Hash([BigInt(chainId), BigInt(address)]));
    this.chainId = chainId;
    this.rawAddress = address;
    this.merkleTree = new IMT(
      imtLeafHasher, 
      this.MAX_DEPTH, 
      zeroValue(address), 
      2,
      signers?.map(s => s.toKeystoreLeaf())
    );
  }

  get root(): string {
    return this.merkleTree.root.toString();
  }

  get depth(): number {
    return this.merkleTree.depth;
  }

  get zeroValue(): string {
    return this.merkleTree.zeroes[0].toString();
  }

  get members(): string[] {
    return this.merkleTree.leaves.map(l => l.toString());
  }

  getMerkleProofOf(signer: bigint): LeanIMTMerkleProof<string> {
    const proof = this.merkleTree.createProof(this.merkleTree.indexOf(signer));
    return {
      root: proof.root.toString(),
      leaf: proof.leaf.toString(),
      index: proof.leafIndex,
      siblings: proof.siblings.map(s => Array.isArray(s) ? s[0].toString() : s.toString()),
    }
  }
}
