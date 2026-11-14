import type { KeystoreLeafRecord } from "../lib/keystore";
import type { PendingWrite } from "../lib/storage";
export function savedReplacement(
  pending: PendingWrite,
  leaves: KeystoreLeafRecord[],
  event: { registryLeaf: bigint; epoch: bigint; registryIndex: bigint },
): boolean {
  return leaves.some(
    (leaf) =>
      leaf.nonce === pending.record.nonce &&
      leaf.registryLeaf !== pending.record.registryLeaf &&
      BigInt(leaf.registryLeaf) === event.registryLeaf &&
      BigInt(leaf.epoch) === event.epoch &&
      BigInt(leaf.leafIndex) === event.registryIndex,
  );
}
