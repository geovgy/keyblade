import { queryOptions, type QueryClient } from "@tanstack/react-query";
import { createPublicClient, http, type Address } from "viem";
import { config } from "../lib/config";
import { rollupChain } from "../lib/wallet";
import { createRegistrySynchronizer } from "../lib/registry-sync";
import type { RecoveryScope } from "../lib/storage";

type RegistryScope = Pick<RecoveryScope, "chainId" | "registry">;
export const registryClient = createPublicClient({ chain: rollupChain, transport: http(config.rollupRpc) });
export const registryQueryKey = (scope?: RegistryScope) => ["registry", scope?.chainId, scope?.registry.toLowerCase()];
const synchronizers = new Map<string, ReturnType<typeof createRegistrySynchronizer>>();

export function registryQueryOptions(scope?: RegistryScope) {
  const queryKey = registryQueryKey(scope);
  return queryOptions({
    queryKey,
    enabled: !!scope && !!config.rollupRpc && config.deploymentStartBlock !== undefined,
    queryFn: () => {
      if (!scope || !config.rollupRpc || config.deploymentStartBlock === undefined) throw new Error("Registry configuration missing");
      const key = JSON.stringify(queryKey);
      let sync = synchronizers.get(key);
      if (!sync) {
        sync = createRegistrySynchronizer(registryClient, { chainId: scope.chainId, address: scope.registry as Address, fromBlock: config.deploymentStartBlock });
        synchronizers.set(key, sync);
      }
      return sync();
    },
    refetchOnWindowFocus: false,
  });
}

export async function refreshRegistryThrough(
  queryClient: QueryClient,
  options: ReturnType<typeof registryQueryOptions>,
  blockNumber: bigint,
) {
  let snapshot = await queryClient.fetchQuery(options);
  // An in-flight query may have pinned its head before this receipt was mined.
  if (snapshot.blockNumber < blockNumber) snapshot = await queryClient.fetchQuery(options);
  if (snapshot.blockNumber < blockNumber)
    throw new Error("Registry sync has not reached the confirmed transaction block yet");
  return snapshot;
}
