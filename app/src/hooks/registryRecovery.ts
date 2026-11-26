import { parseEventLogs, type TransactionReceipt } from "viem";
import { nonceNullifier, type KeystoreIdentity, type KeystoreLeafRecord } from "../lib/keystore";
import { registryAbi } from "../lib/registry";
import type { PendingWrite, RecoveryScope } from "../lib/storage";

export function confirmedRegistryLeaf(
  scope: RecoveryScope,
  identity: KeystoreIdentity,
  pending: PendingWrite,
  receipt: Pick<TransactionReceipt, "status" | "logs" | "transactionHash">,
) {
  if (receipt.status !== "success") throw new Error("Registry transaction reverted");
  if (pending.txHash && pending.txHash.toLowerCase() !== receipt.transactionHash.toLowerCase())
    throw new Error("Receipt transaction hash does not match pending write");
  const expected = nonceNullifier(identity.nullifyingSecret, identity.ethAddress, pending.record.nonce);
  const event = parseEventLogs({ abi: registryAbi, logs: receipt.logs, eventName: "AccountSet" }).find(event =>
    event.address.toLowerCase() === scope.registry.toLowerCase() &&
    event.args.registryLeaf === BigInt(pending.record.registryLeaf) &&
    event.args.nonceNullifier === expected,
  );
  if (!event) throw new Error("Registry event missing; pending recovery retained");
  return {
    record: { ...pending.record, epoch: String(event.args.epoch), leafIndex: String(event.args.registryIndex), txHash: receipt.transactionHash },
    update: event.args,
  };
}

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
