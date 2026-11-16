import { useMemo } from "react";
import { useQueries } from "@tanstack/react-query";
import { createPublicClient, http } from "viem";
import { config } from "../lib/config";
import { executionChain } from "../lib/wallet";
import type { SavedStealthAccount } from "../lib/storage";

export function useAccountBalances(accounts: SavedStealthAccount[]) {
  const client = useMemo(() => createPublicClient({ chain: executionChain, transport: http(config.executionRpc) }), []);
  return useQueries({ queries: accounts.map(account => ({
    queryKey: ["account-balance", account.executionChainId, config.executionRpc, account.aaAddress.toLowerCase()],
    enabled: !!config.executionRpc && !!config.executionChainId,
    queryFn: async () => {
      if (await client.getChainId() !== account.executionChainId) throw new Error("Execution chain mismatch");
      return client.getBalance({ address: account.aaAddress });
    },
    staleTime: 5_000,
    refetchInterval: 15_000,
  })) });
}
