import {
  BaseError,
  RpcRequestError,
  createPublicClient,
  decodeAbiParameters,
  decodeErrorResult,
  decodeFunctionData,
  defineChain,
  encodeFunctionData,
  http,
  keccak256,
  parseAbi,
  slice,
  stringToHex,
  toHex,
  type Address,
  type Hash,
  type Hex,
} from "viem";
import { feeQuoteTransaction, requestFeeQuote } from "eez-rollupx-sdk/sdk/l2-fees.mjs";
import { privateKeyToAccount } from "viem/accounts";
import { entryPoint08Abi, getUserOperationHash } from "viem/account-abstraction";
import { accountAbi, accountFactoryAbi, honkSignatureParameters } from "../../app/src/lib/abi.ts";
import type { Config } from "./config.ts";
import { ComposerFeeRejection, RpcError } from "./errors.ts";
import { toPackedUserOperation, type UserOperation } from "./user-operation.ts";

const packedTuple =
  "(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData,bytes signature)";
export const simulationAbi = parseAbi([
  `function probe(${packedTuple} op,uint8 phase)`,
]);
const accountVerifierAbi = parseAbi(["function verifier() view returns (address)"]);
const authorizationAbi = parseAbi([
  "function verifyAuth((uint256 rootsHash,bytes32 account,bytes32 nullifier,bool isOwner,bytes20 permissionHash,bytes32 messageHash) auth,bytes proof) view returns (bool)",
]);

export function handleOpsData(op: UserOperation, beneficiary: Address): Hex {
  return encodeFunctionData({
    abi: entryPoint08Abi,
    functionName: "handleOps",
    args: [[toPackedUserOperation(op)], beneficiary],
  });
}

export interface RpcLog {
  address: Address;
  data: Hex;
  topics: Hex[];
  logIndex?: Hex | null;
  [field: string]: unknown;
}
export interface RpcReceipt {
  transactionHash: Hash;
  blockHash: Hash;
  blockNumber: Hex;
  status: Hex;
  logs: RpcLog[];
  [field: string]: unknown;
}
export interface Fees {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}
export interface SignedBundle {
  rawTransaction: Hex;
  transactionHash: Hash;
}

export interface Gateway {
  readonly address: Address;
  assertReady(): Promise<void>;
  estimateBundle(op: UserOperation, fees?: Fees): Promise<bigint>;
  estimateProbe(op: UserOperation, phase: 0 | 1): Promise<bigint>;
  getFees(): Promise<Fees>;
  quoteAuthorization(op: UserOperation): Promise<Fees>;
  getPendingNonce(): Promise<number>;
  getBlockNumber(): Promise<bigint>;
  signBundle(
    op: UserOperation,
    nonce: number,
    gas: bigint,
    fees: Fees,
  ): Promise<SignedBundle>;
  submit(raw: Hex): Promise<Hash>;
  getReceipt(hash: Hash): Promise<RpcReceipt | null>;
}

// Extract only hex revert data. Never expose signed transactions, RPC URLs or keys from viem errors.
export function revertData(error: unknown): Hex | undefined {
  const visited = new Set<object>();
  function visit(value: unknown, depth: number): Hex | undefined {
    if (
      depth > 8 ||
      value === null ||
      typeof value !== "object" ||
      visited.has(value)
    )
      return;
    visited.add(value);
    for (const key of ["data", "cause", "error"]) {
      const candidate = (value as Record<string, unknown>)[key];
      if (
        typeof candidate === "string" &&
        /^0x(?:[0-9a-f]{2})*$/i.test(candidate)
      )
        return candidate as Hex;
      const nested = visit(candidate, depth + 1);
      if (nested) return nested;
    }
  }
  return visit(error, 0);
}

export function simulationError(error: unknown, op?: UserOperation): RpcError {
  if (error instanceof RpcError) return error;
  const data = revertData(error);
  if (data) {
    try {
      const decoded = decodeErrorResult({ abi: entryPoint08Abi, data });
      if (
        decoded.errorName === "FailedOp" ||
        decoded.errorName === "FailedOpWithRevert"
      ) {
        const reason = decoded.args[1];
        const code = /^AA(24|34)/.test(reason)
          ? -32507
          : /^AA(22|32)/.test(reason)
            ? -32503
            : /^AA(3|50)/.test(reason)
              ? -32501
              : -32500;
        return new RpcError(code, reason, {
          ...(op?.paymaster && /^AA(3|50)/.test(reason)
            ? { paymaster: op.paymaster }
            : {}),
          revertData: data,
        });
      }
      if (decoded.errorName === "PostOpReverted") {
        return new RpcError(-32501, "Paymaster postOp reverted", {
          paymaster: op?.paymaster,
          revertData: data,
        });
      }
    } catch {
      /* A remote or account custom error may not belong to EntryPoint. */
    }
    return new RpcError(-32500, "Composed simulation reverted", {
      revertData: data,
    });
  }
  return new RpcError(
    -32000,
    "EEZ composer simulation unavailable; retry when its execution context is ready",
  );
}

export class ViemGateway implements Gateway {
  readonly account;
  readonly address: Address;
  readonly chain;
  readonly source;
  readonly composer;

  constructor(readonly config: Config) {
    this.account = privateKeyToAccount(config.privateKey);
    this.address = this.account.address;
    this.chain = defineChain({
      id: config.chainId,
      name: "EEZ source chain",
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [config.rpcUrl] } },
    });
    this.source = createPublicClient({
      chain: this.chain,
      transport: http(config.rpcUrl, {
        timeout: config.rpcTimeoutMs,
        retryCount: 0,
      }),
    });
    this.composer = createPublicClient({
      chain: this.chain,
      transport: http(config.composerUrl, {
        timeout: config.rpcTimeoutMs,
        retryCount: 0,
      }),
    });
  }

  async assertReady() {
    const [sourceId, composerId, entryPointCode, simulatorCode] =
      await Promise.all([
        this.source.getChainId(),
        this.composer.getChainId(),
        this.source.getCode({ address: this.config.entryPoint }),
        this.source.getCode({ address: this.config.simulationAddress }),
      ]);
    if (
      sourceId !== this.config.chainId ||
      composerId !== this.config.chainId
    ) {
      throw new Error(
        "L1_RPC_URL and EEZ_COMPOSER_RPC_URL must both serve CHAIN_ID",
      );
    }
    if (
      !entryPointCode ||
      entryPointCode === "0x" ||
      !simulatorCode ||
      simulatorCode === "0x"
    ) {
      throw new Error(
        "EntryPoint and simulation helper must be deployed on the source chain",
      );
    }
    const canonical = await this.source.readContract({
      address: this.config.simulationAddress,
      abi: parseAbi(["function canonicalEntryPoint() view returns (address)"]),
      functionName: "canonicalEntryPoint",
    });
    if (canonical.toLowerCase() !== this.config.entryPoint.toLowerCase())
      throw new Error("Simulation helper targets a different EntryPoint");
  }

  async estimateBundle(op: UserOperation, fees?: Fees) {
    try {
      return await this.composer.estimateGas({
        // Address-only simulation avoids viem preparing a local-account transaction
        // and adding legacy gasPrice alongside our EIP-1559 fee fields.
        account: this.address,
        to: this.config.entryPoint,
        data: handleOpsData(op, this.address),
        gas: this.config.maxBundleGas,
        ...(fees ?? {}),
        blockTag: "pending",
      });
    } catch (error) {
      throw simulationError(error, op);
    }
  }

  async estimateProbe(op: UserOperation, phase: 0 | 1) {
    try {
      return await this.composer.estimateGas({
        account: this.address,
        to: this.config.simulationAddress,
        data: encodeFunctionData({
          abi: simulationAbi,
          functionName: "probe",
          args: [toPackedUserOperation(op), phase],
        }),
        gas: this.config.maxBundleGas,
        maxFeePerGas: 0n,
        maxPriorityFeePerGas: 0n,
        blockTag: "pending",
      });
    } catch (error) {
      throw simulationError(error, op);
    }
  }

  async getFees(): Promise<Fees> {
    return this.source.estimateFeesPerGas();
  }

  async quoteAuthorization(op: UserOperation): Promise<Fees> {
    const chainId = toHex(this.config.chainId);
    try {
      const [stub] = decodeAbiParameters(honkSignatureParameters, op.signature);
      const deployment = op.factoryData ? decodeFunctionData({ abi: accountFactoryAbi, data: op.factoryData }) : undefined;
      if (deployment && deployment.functionName !== "createAccount")
        throw new RpcError(-32602, "Composer fee quotes require AccountFactory.createAccount calldata");
      const implementation = deployment?.args[0] ?? op.sender;
      const factoryOwner = deployment?.args[1];
      const [verifier, account] = await Promise.all([
        this.source.readContract({ address: implementation, abi: accountVerifierAbi, functionName: "verifier" }),
        factoryOwner ?? this.source.readContract({ address: op.sender, abi: accountAbi, functionName: "owner" }),
      ]);
      const messageHash = getUserOperationHash({
        userOperation: op, entryPointAddress: this.config.entryPoint, entryPointVersion: "0.8", chainId: this.config.chainId,
      });
      // Price the cross-chain authorization call with the full-size dummy proof.
      // A false verification result is valid for this advisory, unsigned quote.
      const transaction = {
        type: "0x2",
        chainId,
        from: this.address,
        to: verifier,
        value: "0x0",
        data: encodeFunctionData({
          abi: authorizationAbi,
          functionName: "verifyAuth",
          args: [{
            rootsHash: stub.rootsHash, account, nullifier: stub.nullifier, isOwner: stub.isOwner, messageHash,
            permissionHash: stub.permission === "0x" ? toHex(0n, { size: 20 }) : slice(keccak256(stub.permission), 0, 20),
          }, stub.proof],
        }),
      };
      const [quote, balance] = await Promise.all([
        requestFeeQuote({
          rpc: (method: string, params: unknown[]) =>
            this.composer.request({ method, params } as never),
          transaction,
          transactionTypes: ["0x2"],
        }),
        this.source.getBalance({ address: this.address, blockTag: "pending" }),
      ]);
      const quoted = feeQuoteTransaction({
        quote,
        transaction,
        type: "0x2",
        chainId,
        keccak256: (value: string) => keccak256(stringToHex(value)),
        maxTotalFee: balance,
      });
      if (BigInt(quoted.gas) > this.config.maxBundleGas)
        throw new RpcError(-32500, "Authorization quote exceeds MAX_BUNDLE_GAS");
      return {
        maxFeePerGas: BigInt(quoted.maxFeePerGas),
        maxPriorityFeePerGas: BigInt(quoted.maxPriorityFeePerGas),
      };
    } catch (error) {
      if (error instanceof RpcError) throw error;
      throw new RpcError(-32000, "EEZ composer could not quote this UserOperation; retry the fee quote");
    }
  }

  getPendingNonce() {
    return this.source.getTransactionCount({
      address: this.address,
      blockTag: "pending",
    });
  }
  getBlockNumber() {
    return this.source.getBlockNumber({ cacheTime: 0 });
  }

  async signBundle(
    op: UserOperation,
    nonce: number,
    gas: bigint,
    fees: Fees,
  ): Promise<SignedBundle> {
    const balance = await this.source.getBalance({
      address: this.address,
      blockTag: "pending",
    });
    if (balance < gas * fees.maxFeePerGas)
      throw new RpcError(
        -32000,
        "Bundler EOA has insufficient ETH for this transaction",
      );
    const rawTransaction = await this.account.signTransaction({
      chainId: this.config.chainId,
      type: "eip1559",
      nonce,
      gas,
      to: this.config.entryPoint,
      data: handleOpsData(op, this.address),
      value: 0n,
      ...fees,
    });
    return { rawTransaction, transactionHash: keccak256(rawTransaction) };
  }

  async submit(raw: Hex) {
    // No public-RPC fallback: same-block EEZ composition belongs to this ingress.
    try {
      return await this.composer.sendRawTransaction({ serializedTransaction: raw });
    } catch (error) {
      const response = error instanceof BaseError
        ? error.walk((cause) => cause instanceof RpcRequestError)
        : undefined;
      if (
        response instanceof RpcRequestError &&
        response.code === -32003 &&
        (response.data as { code?: string } | undefined)?.code === "l1_tip_underfunded"
      )
        throw new ComposerFeeRejection();
      throw error;
    }
  }

  async getReceipt(hash: Hash): Promise<RpcReceipt | null> {
    return (await this.source.request({
      method: "eth_getTransactionReceipt",
      params: [hash],
    })) as RpcReceipt | null;
  }
}

export const quantity = (value: bigint | number) => toHex(value);
