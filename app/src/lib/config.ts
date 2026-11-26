import { isAddress, zeroAddress, type Address } from "viem";
import { DEFAULT_VERIFICATION_GAS_FLOOR } from "./user-operation-gas";

const env = import.meta.env;
function chainId(key: string): number | undefined {
  const value = Number(env[key]);
  return Number.isSafeInteger(value) && value > 0 ? value : undefined;
}
function address(key: string): Address | undefined {
  const value = env[key];
  return typeof value === "string" && isAddress(value) && value !== zeroAddress
    ? value
    : undefined;
}
function endpoint(key: string, relative = false): string | undefined {
  const value = env[key]?.trim();
  if (!value) return undefined;
  if (relative && value.startsWith("/") && !value.startsWith("//"))
    return new URL(value, globalThis.location?.origin ?? "http://localhost")
      .href;
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol) ? value : undefined;
  } catch {
    return undefined;
  }
}
function positiveBigint(key: string): bigint | undefined {
  const value = env[key]?.trim();
  if (!value || !/^\d+$/.test(value)) return undefined;
  const parsed = BigInt(value);
  return parsed > 0n && parsed < 1n << 128n ? parsed : undefined;
}
const localDemo = env.VITE_LOCAL_DEMO === "true";
export const config = {
  localDemo,
  sponsorshipEnabled: !localDemo && env.VITE_GAS_SPONSORSHIP_ENABLED !== "false",
  rollupChainId: chainId("VITE_ROLLUPX_CHAIN_ID"),
  executionChainId: chainId("VITE_EXECUTION_CHAIN_ID"),
  rollupRpc: endpoint("VITE_ROLLUPX_RPC_URL", true),
  executionRpc: endpoint("VITE_EXECUTION_RPC_URL", true),
  registry: address("VITE_REGISTRY_ADDRESS"),
  registryProxy: localDemo
    ? address("VITE_REGISTRY_ADDRESS")
    : address("VITE_REGISTRY_PROXY_ADDRESS"),
  factory: address("VITE_FACTORY_ADDRESS"),
  implementation: address("VITE_IMPLEMENTATION_ADDRESS"),
  entryPoint: address("VITE_ENTRYPOINT_ADDRESS"),
  verifier: address("VITE_AUTHORIZATION_PROXY_ADDRESS"),
  verificationGasFloor: positiveBigint("VITE_VERIFICATION_GAS_FLOOR"),
  transferVerificationGasLimit: positiveBigint("VITE_TRANSFER_VERIFICATION_GAS_LIMIT"),
  composerFeeQuotes: env.VITE_EEZ_COMPOSER_FEE_QUOTES === "true",
  bundlerUrl: endpoint("VITE_BUNDLER_URL", true),
  pimlicoUrl: endpoint("VITE_PIMLICO_URL", true),
  walletConnectProjectId: env.VITE_WALLETCONNECT_PROJECT_ID as
    | string
    | undefined,
  deploymentStartBlock: /^\d+$/.test(env.VITE_DEPLOYMENT_START_BLOCK ?? "")
    ? BigInt(env.VITE_DEPLOYMENT_START_BLOCK)
    : undefined,
};
export const missingConfig = Object.entries(config)
  .filter(
    ([key, value]) =>
      !["walletConnectProjectId", "verificationGasFloor", "transferVerificationGasLimit"].includes(key) &&
      value === undefined,
  )
  .map(([key]) => key);

if (
  config.executionChainId &&
  config.executionChainId === config.rollupChainId &&
  !(config.localDemo && config.executionChainId === 31337)
)
  missingConfig.push("distinct RollupX and execution chain IDs");

if (
  config.localDemo &&
  (config.executionChainId !== 31337 || config.rollupChainId !== 31337)
)
  missingConfig.push("local demo requires chain 31337");

if (
  env.VITE_VERIFICATION_GAS_FLOOR?.trim() &&
  config.verificationGasFloor === undefined
)
  missingConfig.push("valid positive VITE_VERIFICATION_GAS_FLOOR below 2^128");

if (
  env.VITE_TRANSFER_VERIFICATION_GAS_LIMIT?.trim() &&
  (config.transferVerificationGasLimit === undefined ||
    config.transferVerificationGasLimit < (config.verificationGasFloor ?? DEFAULT_VERIFICATION_GAS_FLOOR))
)
  missingConfig.push("VITE_TRANSFER_VERIFICATION_GAS_LIMIT at least as high as the verification gas floor");
