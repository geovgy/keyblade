import { toHex } from "viem";

/** bb.js 6 returns proof bytes as concatenated fields, without public inputs. */
export function recursiveProofFields(
  proof: Uint8Array,
  artifacts: { vkAsFields: string[]; vkHash: string },
) {
  // Match bb_proof_verification v6.0.0's UltraHonk ZK ABI. Its JS helper's
  // proofAsFields is an empty stub; the proof bytes already contain the fields.
  if (proof.length !== 458 * 32 || artifacts.vkAsFields.length !== 115)
    throw new Error("Unexpected recursive proof dimensions (requires bb.js 6 ZK Honk)");
  return {
    vk: artifacts.vkAsFields,
    proof: Array.from({ length: 458 }, (_, i) => toHex(proof.slice(i * 32, (i + 1) * 32))),
    vk_hash: artifacts.vkHash,
  };
}
