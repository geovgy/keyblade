import { createConfig, http } from "wagmi";
import { injected, walletConnect } from "wagmi/connectors";
import {
  defineChain,
  recoverMessageAddress,
  type Address,
  type Hex,
} from "viem";
import { mainnet } from "viem/chains";
import { createIdentity, type KeystoreIdentity } from "./keystore";
import { config } from "./config";
export const rollupChain = defineChain({
  id: config.rollupChainId ?? 31337,
  name: config.localDemo ? "Keystore Local" : "RollupX",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: [config.rollupRpc ?? "http://localhost:8545"] } },
});
export const executionChain = defineChain({
  id: config.executionChainId ?? 31338,
  name: config.localDemo ? rollupChain.name : config.executionChainId === mainnet.id ? mainnet.name : "Execution network",
  blockExplorers: config.executionChainId === mainnet.id ? mainnet.blockExplorers : undefined,
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: {
    default: { http: [config.executionRpc ?? "http://localhost:8546"] },
  },
});
export const walletConfig = createConfig({
  chains: config.localDemo ? [rollupChain] : [rollupChain, executionChain],
  connectors: [
    injected(),
    ...(config.walletConnectProjectId
      ? [
          walletConnect({
            projectId: config.walletConnectProjectId,
            showQrModal: false,
          }),
        ]
      : []),
  ],
  transports: { [rollupChain.id]: http(), [executionChain.id]: http() },
});
export const recoveryMessage = (chainId: number, registry: string) =>
  `EEZ Keystore identity recovery\nVersion: 1\nRollupX chain: ${chainId}\nRegistry: ${registry.toLowerCase()}\nSign this exact message to recover your private keystore identity.`;

export async function verifyRecoveryIdentity(
  address: Address,
  message: string,
  signature: Hex,
  existing?: KeystoreIdentity,
): Promise<KeystoreIdentity> {
  const signer = await recoverMessageAddress({ message, signature });
  if (signer.toLowerCase() !== address.toLowerCase())
    throw new Error(
      "Recovery signature does not match the wallet that requested it. No identity was changed.",
    );
  const recovered = createIdentity(address, signature);
  if (
    existing &&
    (existing.accountAddress !== recovered.accountAddress ||
      existing.nullifyingSecret !== recovered.nullifyingSecret)
  )
    throw new Error(
      "This wallet produced a different recovery signature. Your existing identity is preserved; use its recovery backup.",
    );
  return existing ?? recovered;
}
