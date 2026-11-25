import { getAddress, isAddress, isHex, type Address, type Hex } from "viem";
import { entryPoint08Address } from "viem/account-abstraction";

export interface Config {
  privateKey: Hex;
  rpcUrl: string;
  composerUrl: string;
  composerFeeQuotes: boolean;
  entryPoint: Address;
  simulationAddress: Address;
  chainId: number;
  hostname: string;
  port: number;
  apiKey?: string;
  dataFile: string;
  maxPending: number;
  maxRecords: number;
  maxRequestBytes: number;
  maxCallGas: bigint;
  maxVerificationGas: bigint;
  maxBundleGas: bigint;
  gasSearchPrecision: bigint;
  rpcTimeoutMs: number;
  resubmitIntervalMs: number;
  confirmationBlocks: bigint;
}

export function loadConfig(
  env: Record<string, string | undefined> = process.env,
): Config {
  const required = (name: string) => {
    const value = env[name];
    if (!value) throw new Error(`${name} is required`);
    return value;
  };
  const integer = (name: string, fallback: number) => {
    const value = Number(env[name] ?? fallback);
    if (!Number.isSafeInteger(value) || value <= 0)
      throw new Error(`${name} must be a positive integer`);
    return value;
  };
  const address = (name: string, fallback?: Address) => {
    const value = env[name] ?? fallback ?? required(name);
    if (!isAddress(value) || /^0x0{40}$/i.test(value))
      throw new Error(`${name} must be a nonzero address`);
    return getAddress(value);
  };
  const url = (name: string) => {
    const value = required(name);
    if (!["http:", "https:"].includes(new URL(value).protocol))
      throw new Error(`${name} must use HTTP(S)`);
    return value;
  };
  const privateKey = required("PRIVATE_KEY");
  if (!isHex(privateKey) || privateKey.length !== 66)
    throw new Error("PRIVATE_KEY must be a 32-byte hex key");
  if (
    BigInt(privateKey) === 0n ||
    BigInt(privateKey) >=
      0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
  ) {
    throw new Error("PRIVATE_KEY must be a valid secp256k1 scalar");
  }
  const config: Config = {
    privateKey,
    rpcUrl: url("L1_RPC_URL"),
    composerUrl: url("EEZ_COMPOSER_RPC_URL"),
    composerFeeQuotes: env.EEZ_COMPOSER_FEE_QUOTES === "true",
    entryPoint: address("ENTRY_POINT", entryPoint08Address),
    simulationAddress: address("SIMULATION_ADDRESS"),
    chainId: integer("CHAIN_ID", 1),
    hostname: env.HOST ?? "127.0.0.1",
    port: integer("PORT", 4337),
    apiKey: env.API_KEY,
    dataFile: env.DATA_FILE ?? "./data/user-operations.json",
    maxPending: integer("MAX_PENDING", 32),
    maxRecords: integer("MAX_RECORDS", 10_000),
    maxRequestBytes: integer("MAX_REQUEST_BYTES", 262_144),
    maxCallGas: BigInt(integer("MAX_CALL_GAS", 5_000_000)),
    maxVerificationGas: BigInt(integer("MAX_VERIFICATION_GAS", 3_000_000)),
    maxBundleGas: BigInt(integer("MAX_BUNDLE_GAS", 15_000_000)),
    gasSearchPrecision: BigInt(integer("GAS_SEARCH_PRECISION", 5_000)),
    rpcTimeoutMs: integer("RPC_TIMEOUT_MS", 30_000),
    resubmitIntervalMs: integer("RESUBMIT_INTERVAL_MS", 30_000),
    confirmationBlocks: BigInt(integer("CONFIRMATION_BLOCKS", 12)),
  };
  if (config.port > 65535) throw new Error("PORT must be at most 65535");
  if (config.maxPending > config.maxRecords)
    throw new Error("MAX_PENDING must not exceed MAX_RECORDS");
  return config;
}
