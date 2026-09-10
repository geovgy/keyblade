import { type LeanIMTMerkleProof } from "@zk-kit/lean-imt";
import { IMT } from "@zk-kit/imt";
import { imtLeafHasher, zeroValue } from "./utils/merkle";
import { concat, hexToBigInt, keccak256, toBytes, toHex, type Address, type Hex } from "viem";
import { Signer } from "./signer";
import { poseidon2Hash } from "@zkpassport/poseidon2";

const ACCOUNT_CONFIG_TYPEHASH = new Uint8Array(32);

export function getAccount(chainId: bigint, id: bigint, ethAddress: Address, admin: bigint): bigint {
  const accountId = poseidon2Hash([id, admin]);
  const account = poseidon2Hash([hexToBigInt(ethAddress), accountId]);
  return poseidon2Hash([chainId, account]);
}

export function getAccountConfigMessage(eip712Domain: Hex, account: bigint, keystoreRoot: bigint): Hex {
  const structHash = keccak256(concat([
    ACCOUNT_CONFIG_TYPEHASH,
    toBytes(account, { size: 32 }),
    toBytes(keystoreRoot, { size: 32 }),
  ]));
  return keccak256(concat([
    toBytes("0x1901"),
    toBytes(eip712Domain, { size: 32 }),
    toBytes(structHash, { size: 32 }),
  ]));
}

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
