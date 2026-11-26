import type { Address, PublicClient } from "viem";
import { field } from "./keystore";
import { loadRegistry, RegistryState, type RegistrySnapshot } from "./registry";

type Deployment = { chainId: number; address: Address; fromBlock: bigint };
type CheckpointStorage = Pick<Storage, "getItem" | "setItem">;
type StoredSnapshot = Omit<RegistrySnapshot, "state" | "blockNumber" | "currentEpoch"> & {
  blockNumber: string;
  currentEpoch: string;
  epochs: ReturnType<RegistryState["exportCheckpoint"]>;
};
const checkpointKey = ({ chainId, address, fromBlock }: Deployment) =>
  `eez:registry:1:${chainId}:${address.toLowerCase()}:${fromBlock}`;

export function canSaveRegistryHints(snapshot: RegistrySnapshot, fromBlock: bigint) {
  try {
    const raw = globalThis.localStorage?.getItem(checkpointKey({ ...snapshot, fromBlock }));
    if (!raw) return true;
    const cached: Pick<StoredSnapshot, "blockNumber" | "blockHash"> = JSON.parse(raw);
    // Another tab may have verified newer state or a different branch already.
    const block = BigInt(cached.blockNumber);
    return block < snapshot.blockNumber || (block === snapshot.blockNumber && cached.blockHash === snapshot.blockHash);
  } catch {
    return true;
  }
}

export function createRegistrySynchronizer(
  client: PublicClient,
  deployment: Deployment,
  storage: () => CheckpointStorage | undefined = () => globalThis.localStorage,
) {
  const key = checkpointKey(deployment);
  let verified: RegistrySnapshot | undefined;
  let previous: Promise<RegistrySnapshot> | undefined;

  function readStored() {
    try { return storage()?.getItem(key); }
    catch { return undefined; }
  }

  function restore(raw: ReturnType<typeof readStored>): RegistrySnapshot | undefined {
    try {
      if (!raw) return;
      const saved: StoredSnapshot = JSON.parse(raw);
      if (saved.chainId !== deployment.chainId || saved.address.toLowerCase() !== deployment.address.toLowerCase() ||
          !/^\d+$/.test(saved.blockNumber) || !/^0x[\da-f]{64}$/i.test(saved.blockHash)) return;
      const blockNumber = BigInt(saved.blockNumber);
      if (blockNumber < deployment.fromBlock) return;
      return {
        address: deployment.address,
        chainId: saved.chainId,
        blockNumber,
        blockHash: saved.blockHash,
        currentEpoch: field(saved.currentEpoch, "Current epoch"),
        state: RegistryState.restoreCheckpoint(saved.epochs),
      };
    } catch {
      // A missing or unreadable public cache can be rebuilt from the chain.
    }
  }

  function canPublish(snapshot: RegistrySnapshot, startedWith: ReturnType<typeof readStored>) {
    const current = readStored();
    if (!current || current === startedWith) return true;
    try {
      const saved: Pick<StoredSnapshot, "blockNumber"> = JSON.parse(current);
      // A different tab finished while this refresh was in flight. Keep its checkpoint if it has caught up to ours.
      return BigInt(saved.blockNumber) < snapshot.blockNumber;
    } catch {
      return true;
    }
  }

  async function refresh() {
    const startedWith = readStored();
    const checkpoint = verified ? { snapshot: verified } : undefined;
    const restored = checkpoint ? undefined : restore(startedWith);
    const next = await loadRegistry(client, deployment, restored ? { snapshot: restored, restored: true } : checkpoint);
    if (next !== verified && (!restored || next.blockHash !== restored.blockHash || next.state !== restored.state) && canPublish(next, startedWith)) {
      const saved: StoredSnapshot = {
        address: next.address,
        chainId: next.chainId,
        blockNumber: String(next.blockNumber),
        blockHash: next.blockHash,
        currentEpoch: String(next.currentEpoch),
        epochs: next.state.exportCheckpoint(),
      };
      try { storage()?.setItem(key, JSON.stringify(saved)); }
      catch { /* Keep the verified in-memory checkpoint when storage is unavailable. */ }
    }
    verified = next;
    return next;
  }

  return () => {
    // Finish earlier refreshes before pinning a new head or replacing the checkpoint.
    previous = previous ? previous.then(refresh, refresh) : refresh();
    return previous;
  };
}
