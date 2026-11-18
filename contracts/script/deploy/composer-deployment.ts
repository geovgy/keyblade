import {
  getAddress,
  getCreate2Address,
  isAddress,
  isHex,
  keccak256,
  parseAbi,
  stringToHex,
  type Address,
  type Hex,
} from "viem";
import { feeQuoteTransaction, requestFeeQuote } from "eez-rollupx-sdk/sdk/l2-fees.mjs";

export const rollupFactory = getAddress("0x4e59b44847b379578588920cA78FbF26c0B4956C");
export const factoryRuntime =
  "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3" as const;
export const managerAbi = parseAbi([
  "function computeCrossChainProxyAddress(address originalAddress,uint64 originalRollupId) view returns (address)",
  "function getOrCreateCrossChainProxy(address originalAddress,uint64 originalRollupId) returns (address)",
]);

export interface FoundryRun {
  chain: number;
  transactions: {
    transactionType: string;
    contractName?: string;
    contractAddress?: string;
    transaction: { to?: string; input?: string; data?: string; value?: string; chainId?: string };
  }[];
  returns?: Record<string, { value: string }>;
}

export interface Deployment {
  name: string;
  address: Address;
  data: Hex;
}

/** Reuse Forge's linked initcode, including every automatically deployed library.
 * CREATE2 depends on the destination factory, salt and initcode, not the caller.
 * Sending these bytes through its L1 proxy therefore preserves all L2 addresses.
 */
export function deploymentPlan(run: FoundryRun, chainId: number): Deployment[] {
  if (run.chain !== chainId || !Array.isArray(run.transactions))
    throw new Error("Forge plan is for a different RollupX chain");
  const seen = new Set<string>();
  return run.transactions.map((record, index) => {
    const tx = record.transaction;
    if (
      !["CREATE2", "CALL"].includes(record.transactionType) ||
      !tx || !isAddress(tx.to ?? "") ||
      tx.to!.toLowerCase() !== rollupFactory.toLowerCase() ||
      BigInt(tx.value ?? "0x0") !== 0n ||
      (tx.chainId !== undefined && BigInt(tx.chainId) !== BigInt(chainId))
    ) throw new Error("Forge plan must contain only zero-value RollupX CREATE2 factory calls");
    const data = tx.input ?? tx.data;
    if (!data || !isHex(data, { strict: true }) || !/^0x(?:[0-9a-f]{2})+$/i.test(data) || data.length <= 66)
      throw new Error("Factory call is missing its salt or initcode");
    const address = getCreate2Address({
      from: rollupFactory,
      salt: data.slice(0, 66) as Hex,
      bytecodeHash: keccak256(`0x${data.slice(66)}`),
    });
    if (record.transactionType === "CREATE2" && record.contractAddress?.toLowerCase() !== address.toLowerCase())
      throw new Error("Forge library address does not match CREATE2 initcode");
    if (seen.has(address)) throw new Error("Duplicate deployment in Forge plan");
    seen.add(address);
    return { name: record.contractName || `contract ${index + 1}`, address, data };
  });
}

export function assertFactoryCode(code: Hex | undefined) {
  if (code?.toLowerCase() !== factoryRuntime)
    throw new Error("RollupX must contain the canonical CREATE2 factory at 0x4e59; Safe is not required");
}

export interface UnsignedDeployment {
  chainId: 1;
  type: "eip1559";
  to: Address;
  data: Hex;
  value: bigint;
  nonce: number;
  gas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

export interface PendingDeployment {
  hash: Hex;
  raw: Hex;
  expected: Address;
  remote: boolean;
}

/** Save the exact signed transaction before the first network write. A timeout
 * leaves one known hash/nonce to reconcile, rather than creating a new attempt.
 */
export async function submitDeployment(
  tx: UnsignedDeployment,
  expected: Address,
  remote: boolean,
  maxFee: bigint,
  io: {
    nonce: () => Promise<number>;
    balance: () => Promise<bigint>;
    sign: (tx: UnsignedDeployment) => Promise<Hex>;
    save: (pending: PendingDeployment) => Promise<void>;
    broadcast: (raw: Hex) => Promise<Hex>;
    confirm: (pending: PendingDeployment) => Promise<void>;
  },
) {
  const maximum = tx.gas * tx.maxFeePerGas;
  if (maximum > maxFee) throw new Error("Transaction exceeds MAX_COMPOSER_TX_FEE_WEI");
  const [nonce, balance] = await Promise.all([io.nonce(), io.balance()]);
  if (nonce !== tx.nonce) throw new Error("Deployment wallet nonce changed; do not share its nonce stream");
  if (balance < maximum) throw new Error("Deployment wallet needs more mainnet ETH");
  const raw = await io.sign(tx);
  const pending = { hash: keccak256(raw), raw, expected, remote };
  await io.save(pending);
  const acknowledged = await io.broadcast(raw);
  if (acknowledged.toLowerCase() !== pending.hash) throw new Error("Composer returned an unexpected transaction hash");
  await io.confirm(pending);
}

function nonceNumber(value: string): number {
  const nonce = BigInt(value);
  if (nonce > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("Nonce exceeds safe integer range");
  return Number(nonce);
}

export async function quotedDeployment(
  rpc: (method: string, params: unknown[]) => Promise<unknown>,
  from: Address,
  proxy: Address,
  data: Hex,
  maxTotalFee: bigint,
): Promise<UnsignedDeployment> {
  const transaction = { type: "0x2", chainId: "0x1", from, to: proxy, data, value: "0x0" };
  const quote = await requestFeeQuote({ rpc, transaction, transactionTypes: ["0x2"] });
  const tx = feeQuoteTransaction({
    quote,
    transaction,
    type: "0x2",
    chainId: "0x1",
    keccak256: (value: string) => keccak256(stringToHex(value)),
    maxTotalFee,
  });
  return {
    chainId: 1, type: "eip1559", to: getAddress(tx.to), data: tx.data as Hex,
    value: 0n, nonce: nonceNumber(tx.nonce), gas: BigInt(tx.gas),
    maxFeePerGas: BigInt(tx.maxFeePerGas), maxPriorityFeePerGas: BigInt(tx.maxPriorityFeePerGas),
  };
}

