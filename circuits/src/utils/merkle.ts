import { poseidon2Hash } from "@zkpassport/poseidon2";
import { encodePacked, keccak256 } from "viem";

export const imtLeafHasher = (input: (bigint | number | string)[]) => {
  return poseidon2Hash(input.map(i => BigInt(i)));
}

export function zeroValue(initialValue: bigint|number|string): bigint {
  return BigInt(keccak256(encodePacked(["uint256"], [BigInt(initialValue)]))) >> BigInt(8)
}