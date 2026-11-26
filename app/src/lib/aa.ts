import {
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  rpcSchema,
  toHex,
  type Address,
  type Hex,
} from "viem";
import {
  formatUserOperationRequest,
  getUserOperationHash,
  getUserOperationTypedData,
  type UserOperation,
  type UserOperationReceipt,
} from "viem/account-abstraction";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import { accountAbi, accountFactoryAbi, honkSignatureParameters } from "./abi";
import { DEFAULT_VERIFICATION_GAS_FLOOR, validateGasOverrides, type GasOverrides } from "./user-operation-gas";
export type AARecord = {
  id: string;
  blinding: string;
  accountAddress: string;
  aaAddress: Address;
  factoryNonce: string;
  keystoreAccount: string;
  sourceChainId: string;
  factory: Address;
  implementation: Address;
};
export type HonkSignature = {
  proof: Hex;
  isOwner: boolean;
  nullifier: Hex;
  rootsHash: bigint;
  permission: Hex;
};
export const encodeHonkSignature = (s: HonkSignature): Hex =>
  encodeAbiParameters(honkSignatureParameters, [s]);
// AccountSignatureHonkVerifier.calculateProofSize(LOG_N = 20), ZK Keccak Honk.
// Keep the stub the same size as execution proofs without initializing a prover.
export const ACCOUNT_PROOF_BYTE_LENGTH = 10_304;
const dummyProof = `0x${"01".repeat(ACCOUNT_PROOF_BYTE_LENGTH)}` as Hex;
const FIELD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export function randomBlinding(): bigint {
  for (;;) {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const n = BigInt(toHex(bytes));
    if (n > 0n && n < FIELD) return n;
  }
}
export async function createAARecord(input: {
  keystoreAccount: string;
  sourceChainId: bigint;
  factory: Address;
  implementation: Address;
  factoryNonce?: bigint;
  readAddress: (
    args: readonly [Address, Hex, bigint, bigint],
  ) => Promise<Address>;
}): Promise<AARecord> {
  const blinding = randomBlinding();
  const accountAddress = poseidon2Hash([
    BigInt(input.keystoreAccount),
    blinding,
  ]).toString();
  const nonce = input.factoryNonce ?? 0n;
  const aaAddress = getAddress(
    await input.readAddress([
      input.implementation,
      toHex(BigInt(accountAddress), { size: 32 }),
      input.sourceChainId,
      nonce,
    ]),
  );
  return {
    id: crypto.randomUUID(),
    blinding: blinding.toString(),
    accountAddress,
    aaAddress,
    factoryNonce: nonce.toString(),
    keystoreAccount: input.keystoreAccount,
    sourceChainId: input.sourceChainId.toString(),
    factory: input.factory,
    implementation: input.implementation,
  };
}
export function factoryData(r: AARecord): Hex {
  return encodeFunctionData({
    abi: accountFactoryAbi,
    functionName: "createAccount",
    args: [
      r.implementation,
      toHex(BigInt(r.accountAddress), { size: 32 }),
      BigInt(r.sourceChainId),
      BigInt(r.factoryNonce),
    ],
  });
}
export const executionData = (target: Address, value: bigint, data: Hex): Hex =>
  encodeFunctionData({
    abi: accountAbi,
    functionName: "execute",
    args: [target, value, data],
  });
export type AccountCall = { target: Address; value: bigint; data: Hex };
export type AccountExecution = AccountCall | { batch: readonly AccountCall[] };

export function accountExecutionData(execution: AccountExecution): Hex {
  if (!("batch" in execution)) return executionData(execution.target, execution.value, execution.data);
  if (!execution.batch.length) throw new Error("A transaction must include at least one call");
  return encodeFunctionData({ abi: accountAbi, functionName: "executeBatch", args: [execution.batch] });
}

export function decodeAccountExecution(callData: Hex): AccountExecution {
  const call = decodeFunctionData({ abi: accountAbi, data: callData });
  if (call.functionName === "executeBatch") return { batch: call.args[0] };
  if (call.functionName === "execute") {
    const [target, value, data] = call.args;
    return { target, value, data };
  }
  throw new Error("Pending operation is not a supported account execution");
}
export type Operation = UserOperation<"0.8">;
/** Callbacks must return complete final gas/paymaster fields before authorization. */
export async function authorizeOperation(input: {
  operation: Operation;
  chainId: number;
  entryPoint: Address;
  finalize?: (operation: Operation) => Promise<Operation>;
  authorize: (context: {
    userOpHash: Hex;
    typedData: ReturnType<typeof getUserOperationTypedData>;
    operation: Readonly<Operation>;
  }) => Promise<HonkSignature>;
}): Promise<{ operation: Operation; userOpHash: Hex }> {
  const finalized = input.finalize ? await input.finalize({ ...input.operation }) : input.operation;
  const operation = Object.freeze({ ...finalized });
  const userOpHash = getUserOperationHash({
    userOperation: operation,
    entryPointAddress: input.entryPoint,
    entryPointVersion: "0.8",
    chainId: input.chainId,
  });
  const signature = await input.authorize({
    userOpHash,
    typedData: getUserOperationTypedData({
      userOperation: operation,
      entryPointAddress: input.entryPoint,
      chainId: input.chainId,
    }),
    operation,
  });
  return {
    operation: Object.freeze({
      ...operation,
      signature: encodeHonkSignature(signature),
    }),
    userOpHash,
  };
}
export class UserOperationExecutionError<
  T extends { success: boolean; userOpHash?: Hex } = UserOperationReceipt,
> extends Error {
  readonly receipt: T;
  readonly userOpHash: Hex | undefined;
  constructor(receipt: T) {
    super("UserOperation execution failed");
    this.name = "UserOperationExecutionError";
    this.receipt = receipt;
    this.userOpHash = receipt.userOpHash;
  }
}
export function requireSuccessfulReceipt<
  T extends { success: boolean; userOpHash?: Hex },
>(receipt: T): T {
  if (!receipt.success) throw new UserOperationExecutionError(receipt);
  return receipt;
}
export class UserOperationNonceChangedError extends Error {
  readonly sender: Address;
  readonly expectedNonce: bigint;
  readonly actualNonce: bigint;
  constructor(sender: Address, expectedNonce: bigint, actualNonce: bigint) {
    super(
      `EntryPoint nonce changed from ${expectedNonce} to ${actualNonce}; reconcile pending operations before preparing a replacement`,
    );
    this.name = "UserOperationNonceChangedError";
    this.sender = sender;
    this.expectedNonce = expectedNonce;
    this.actualNonce = actualNonce;
  }
}

import {
  createPublicClient,
  http,
  keccak256,
  type Chain,
} from "viem";
import { createBundlerClient } from "viem/account-abstraction";
import { createPimlicoClient } from "permissionless/clients/pimlico";
import { entryPointAbi } from "./abi";
import { decodeSignerPermission, matchesPermissionCalldata, signerPermissionHash } from "./signer-permission";
import {
  accountAddress as keystoreAddress,
  type KeystoreLeafRecord,
} from "./keystore";
export type AAServiceConfig = {
  chain: Chain;
  rpcUrl: string;
  bundlerUrl: string;
  pimlicoUrl: string;
  entryPoint: Address;
  /** Registry target on the execution chain: EEZ proxy, or direct registry locally. */
  registryProxy: Address;
  sourceChainId: bigint;
  factory: Address;
  implementation: Address;
  verifier: Address;
  verificationGasFloor?: bigint;
  transferVerificationGasLimit?: bigint;
  composerFeeQuotes?: boolean;
};
export function createAAClients(config: AAServiceConfig) {
  return {
    public: createPublicClient({
      chain: config.chain,
      transport: http(config.rpcUrl),
    }),
    bundler: createBundlerClient({
      chain: config.chain,
      transport: http(config.bundlerUrl),
      rpcSchema: rpcSchema<[{
        Method: "eez_getUserOperationFeeQuote";
        Parameters: [ReturnType<typeof formatUserOperationRequest>, Address];
        ReturnType: { maxFeePerGas: Hex; maxPriorityFeePerGas: Hex };
      }]>(),
    }),
    pimlico: createPimlicoClient({
      chain: config.chain,
      transport: http(config.pimlicoUrl),
      entryPoint: { address: config.entryPoint, version: "0.8" },
    }),
  };
}
export type AAClients = ReturnType<typeof createAAClients>;
export type AuthorizationContext = Parameters<
  Parameters<typeof authorizeOperation>[0]["authorize"]
>[0];
type EstimateRequest = AccountExecution & {
  record: AARecord;
  ownerLeaf: KeystoreLeafRecord;
  rootsHash: bigint;
  permission?: Hex;
  sponsor?: boolean;
  paymasterContext?: unknown;
  gasOverrides?: GasOverrides;
};
export type ExecuteRequest = EstimateRequest & {
  authorize: (
    context: AuthorizationContext & { stage: "final" },
  ) => Promise<HonkSignature>;
};
const sameAddress = (a: string, b: string) =>
  a.toLowerCase() === b.toLowerCase();
function zeroByteGrowth(before: Hex, after: Hex): number {
  let count = 0;
  for (let index = 2; index < before.length; index += 2)
    if (
      before.slice(index, index + 2) === "00" &&
      after.slice(index, index + 2) !== "00"
    )
      count++;
  return count;
}
function gasOverride(value: bigint | undefined, minimum: bigint, label: string): bigint {
  if (value !== undefined && value < minimum)
    throw new Error(`${label} must be at least ${minimum.toLocaleString("en-US")} for this transaction.`);
  return value ?? minimum;
}
// ERC-7677 responses also contain display/control metadata. Only these fields
// belong to a v0.8 UserOperation; never let an RPC response replace its intent.
function paymasterFields(
  data: object,
): Pick<
  Operation,
  | "paymaster"
  | "paymasterData"
  | "paymasterVerificationGasLimit"
  | "paymasterPostOpGasLimit"
> {
  const value = data as Record<string, unknown>;
  if (
    typeof value.paymaster !== "string" ||
    !/^0x[0-9a-fA-F]{40}$/.test(value.paymaster) ||
    BigInt(value.paymaster) === 0n ||
    typeof value.paymasterData !== "string" ||
    !/^0x(?:[0-9a-fA-F]{2})*$/.test(value.paymasterData)
  )
    throw new Error("Paymaster returned invalid v0.8 data");
  const fields: ReturnType<typeof paymasterFields> = {
    paymaster: value.paymaster as Address,
    paymasterData: value.paymasterData as Hex,
  };
  for (const name of [
    "paymasterVerificationGasLimit",
    "paymasterPostOpGasLimit",
  ] as const) {
    const gas = value[name];
    if (gas !== undefined) {
      if (typeof gas !== "bigint" || gas < 0n || gas >= 1n << 128n)
        throw new Error("Paymaster returned invalid gas limits");
      fields[name] = gas;
    }
  }
  return fields;
}
export function createAAService(
  config: AAServiceConfig,
  clients: AAClients = createAAClients(config),
) {
  const verificationGasFloor = config.verificationGasFloor ?? DEFAULT_VERIFICATION_GAS_FLOOR;
  if (verificationGasFloor <= 0n || verificationGasFloor >= 1n << 128n)
    throw new Error("Invalid verification gas floor");
  const transferVerificationGasLimit = config.transferVerificationGasLimit;
  if (transferVerificationGasLimit !== undefined &&
      (transferVerificationGasLimit < verificationGasFloor || transferVerificationGasLimit >= 1n << 128n))
    throw new Error("Invalid ETH transfer verification gas limit");
  const getFeeQuote = async () => (await clients.pimlico.getUserOperationGasPrice()).fast;
  async function createRecord(keystoreAccount: string, factoryNonce = 0n) {
    if ((await clients.public.getChainId()) !== config.chain.id)
      throw new Error("Execution chain mismatch");
    return createAARecord({
      keystoreAccount,
      factoryNonce,
      sourceChainId: config.sourceChainId,
      factory: config.factory,
      implementation: config.implementation,
      readAddress: (args) =>
        clients.public.readContract({
          address: config.factory,
          abi: accountFactoryAbi,
          functionName: "getAddress",
          args,
        }),
    });
  }
  function assertIntent(
    original: Readonly<Operation>,
    candidate: Pick<
      Operation,
      "sender" | "callData" | "factory" | "factoryData"
    >,
  ) {
    if (
      !sameAddress(original.sender, candidate.sender) ||
      original.callData.toLowerCase() !== candidate.callData.toLowerCase() ||
      original.factory?.toLowerCase() !== candidate.factory?.toLowerCase() ||
      original.factoryData?.toLowerCase() !==
        candidate.factoryData?.toLowerCase()
    )
      throw new Error("Replacement operation changes pending intent");
  }
  async function readNonce(sender: Address) {
    return clients.public.readContract({
      address: config.entryPoint,
      abi: entryPointAbi,
      functionName: "getNonce",
      args: [sender, 0n],
    });
  }
  function assertNonce(original: Readonly<Operation>, actual: bigint) {
    if (actual !== original.nonce)
      throw new UserOperationNonceChangedError(
        original.sender,
        original.nonce,
        actual,
      );
  }
  async function estimate(
    request: EstimateRequest,
    original?: Readonly<Operation>,
  ): Promise<Operation> {
    const overrides = { ...request.gasOverrides };
    validateGasOverrides(overrides, verificationGasFloor);
    const r = request.record;
    const callData = accountExecutionData(request);
    const transferTarget = !("batch" in request) && request.value > 0n && request.data === "0x" &&
      BigInt(request.target) > 0xffffn ? request.target : undefined;
    if (
      !sameAddress(r.factory, config.factory) ||
      !sameAddress(r.implementation, config.implementation) ||
      BigInt(r.sourceChainId) !== config.sourceChainId
    )
      throw new Error("Account deployment configuration mismatch");
    if (
      BigInt(r.keystoreAccount) !== keystoreAddress(request.ownerLeaf.keystore)
    )
      throw new Error("Keystore leaf does not belong to account");
    if (
      BigInt(r.blinding) <= 0n ||
      BigInt(r.blinding) >= FIELD ||
      poseidon2Hash([BigInt(r.keystoreAccount), BigInt(r.blinding)]) !==
        BigInt(r.accountAddress)
    )
      throw new Error("Invalid account blinding");
    const expected = await clients.public.readContract({
      address: config.factory,
      abi: accountFactoryAbi,
      functionName: "getAddress",
      args: [
        r.implementation,
        toHex(BigInt(r.accountAddress), { size: 32 }),
        config.sourceChainId,
        BigInt(r.factoryNonce),
      ],
    });
    if (!sameAddress(expected, r.aaAddress))
      throw new Error("Counterfactual address mismatch");
    if (
      (await clients.public.getChainId()) !== config.chain.id ||
      (await clients.bundler.getChainId()) !== config.chain.id
    )
      throw new Error("Execution chain mismatch");
    const supported = await clients.bundler.getSupportedEntryPoints();
    if (!supported.some((a) => sameAddress(a, config.entryPoint)))
      throw new Error("Bundler EntryPoint mismatch");
    const code = await clients.public.getCode({ address: r.aaAddress });
    const deployed = !!code && code !== "0x";
    // Validate implementation immutables even before counterfactual deployment.
    const address = deployed ? r.aaAddress : config.implementation;
    const metadataAbi = [
      ...accountAbi,
      ...([
        {
          type: "function",
          name: "entryPoint",
          stateMutability: "view",
          inputs: [],
          outputs: [{ type: "address" }],
        },
        {
          type: "function",
          name: "verifier",
          stateMutability: "view",
          inputs: [],
          outputs: [{ type: "address" }],
        },
      ] as const),
    ];
    const [ep, verifier, registry] = await Promise.all([
      clients.public.readContract({
        address,
        abi: metadataAbi,
        functionName: "entryPoint",
      }),
      clients.public.readContract({
        address,
        abi: metadataAbi,
        functionName: "verifier",
      }),
      clients.public.readContract({
        address,
        abi: accountAbi,
        functionName: "registry",
      }),
    ]);
    if (
      !sameAddress(ep, config.entryPoint) ||
      !sameAddress(verifier, config.verifier) ||
      !sameAddress(registry[0], config.registryProxy) ||
      (deployed && registry[1] !== config.sourceChainId)
    )
      throw new Error("Account metadata mismatch");
    if (
      deployed &&
      BigInt(
        await clients.public.readContract({
          address,
          abi: accountAbi,
          functionName: "owner",
        }),
      ) !== BigInt(r.accountAddress)
    )
      throw new Error("Account owner mismatch");
    if (original)
      assertIntent(original, {
        sender: r.aaAddress,
        callData,
        ...(!deployed
          ? { factory: config.factory, factoryData: factoryData(r) }
          : {}),
      });
    const isOwner = request.ownerLeaf.keystore.signer.is_owner;
    const permission = request.permission ?? "0x";
    if (
      signerPermissionHash(permission) !==
      BigInt(request.ownerLeaf.keystore.signer.permission_hash)
    )
      throw new Error("Permission does not match signer leaf");
    if (!isOwner) {
      if (permission === "0x") throw new Error("Permission required");
      const p = decodeSignerPermission(permission);
      const block = await clients.public.getBlock();
      if (
        !sameAddress(p.account, r.aaAddress) ||
        (p.chainId !== 0n && p.chainId !== BigInt(config.chain.id)) ||
        p.startTime > block.timestamp ||
        (p.endTime !== 0n && p.endTime < block.timestamp)
      )
        throw new Error("Permission is not valid for account, chain or time");
      if (!matchesPermissionCalldata(p.callData, callData))
        throw new Error("Execution does not match permission");
    }
    const template = { isOwner, permission, rootsHash: request.rootsHash };
    const stub = encodeHonkSignature({
      ...template,
      // Nonzero bytes reserve the maximum calldata cost for the final proof.
      nullifier: `0x${"01".repeat(32)}`,
      proof: dummyProof,
    });
    const nonce = await readNonce(r.aaAddress);
    if (original) assertNonce(original, nonce);
    const fees = await getFeeQuote();
    const maxPriorityFeePerGas = overrides.maxPriorityFeePerGas ?? fees.maxPriorityFeePerGas;
    const maxFeePerGas = overrides.maxFeePerGas ??
      (fees.maxFeePerGas > maxPriorityFeePerGas ? fees.maxFeePerGas : maxPriorityFeePerGas);
    validateGasOverrides({ maxFeePerGas, maxPriorityFeePerGas }, verificationGasFloor);
    let op: Operation = {
      sender: r.aaAddress,
      nonce,
      callData,
      signature: stub,
      callGasLimit: 0n,
      verificationGasLimit: 0n,
      preVerificationGas: 0n,
      maxFeePerGas,
      maxPriorityFeePerGas,
      ...(!deployed
        ? { factory: config.factory, factoryData: factoryData(r) }
        : {}),
    };

    let sponsorshipIsFinal = false;
    if (request.sponsor) {
      const stubData = await clients.pimlico.getPaymasterStubData({
        ...op,
        chainId: config.chain.id,
        entryPointAddress: config.entryPoint,
        context: request.paymasterContext,
      });
      op = { ...op, ...paymasterFields(stubData) };
      sponsorshipIsFinal = stubData.isFinal === true;
    }

    // EntryPoint prefunds the probe using its starting limits. Use smaller
    // defaults for plain ETH transfers and probe within any user-supplied limits.
    const transferCandidate = transferVerificationGasLimit !== undefined && !op.paymaster && transferTarget;
    const recipientCode = transferCandidate
      ? await clients.public.getCode({ address: transferCandidate })
      : undefined;
    const plainTransfer = transferCandidate && (!recipientCode || recipientCode === "0x");
    const gas = await clients.bundler.estimateUserOperationGas({
      ...op,
      callGasLimit: overrides.callGasLimit ?? (plainTransfer ? 75_000n : undefined),
      verificationGasLimit: overrides.verificationGasLimit ?? (plainTransfer ? transferVerificationGasLimit : undefined),
      preVerificationGas: undefined,
      entryPointAddress: config.entryPoint,
    });
    // A dummy proof may fail verification early, so keep the configured floor.
    const verificationMinimum = gas.verificationGasLimit > verificationGasFloor
      ? gas.verificationGasLimit : verificationGasFloor;
    const callGasLimit = gasOverride(overrides.callGasLimit, gas.callGasLimit, "Call gas limit");
    const verificationGasLimit = gasOverride(overrides.verificationGasLimit, verificationMinimum, "Verification gas limit");
    // Reserve for additional nonzero bytes in the limits and overhead words.
    const growingBytes =
      zeroByteGrowth(toHex(gas.callGasLimit, { size: 16 }), toHex(callGasLimit, { size: 16 })) +
      zeroByteGrowth(toHex(gas.verificationGasLimit, { size: 16 }), toHex(verificationGasLimit, { size: 16 })) + 32;
    let overheadMinimum = gas.preVerificationGas + BigInt(growingBytes * 40);
    op = {
      ...op,
      ...gas,
      callGasLimit,
      verificationGasLimit,
      preVerificationGas: gasOverride(overrides.preVerificationGas, overheadMinimum, "Pre-verification gas"),
    };
    if (request.sponsor) {
      if (!sponsorshipIsFinal)
        op = {
          ...op,
          ...paymasterFields(
            await clients.pimlico.getPaymasterData({
              ...op,
              chainId: config.chain.id,
              entryPointAddress: config.entryPoint,
              context: request.paymasterContext,
            }),
          ),
        };
      // Final sponsorship data can change calldata cost. Recheck the chosen fields.
      if (
        op.paymasterVerificationGasLimit === undefined ||
        op.paymasterPostOpGasLimit === undefined
      )
        throw new Error("Paymaster returned incomplete gas limits");
      const checked = await clients.bundler.estimateUserOperationGas({
        ...op,
        entryPointAddress: config.entryPoint,
      });
      if (
        checked.preVerificationGas > op.preVerificationGas ||
        checked.callGasLimit > op.callGasLimit ||
        checked.verificationGasLimit > op.verificationGasLimit ||
        (checked.paymasterVerificationGasLimit ?? 0n) > op.paymasterVerificationGasLimit ||
        (checked.paymasterPostOpGasLimit ?? 0n) > op.paymasterPostOpGasLimit
      )
        throw new Error("Final sponsorship gas is insufficient; request a fresh sponsorship");
      return op;
    }
    if (!config.composerFeeQuotes) return op;
    const quote = await clients.bundler.request({
      method: "eez_getUserOperationFeeQuote",
      params: [formatUserOperationRequest(op), config.entryPoint],
    });
    const quotedCap = BigInt(quote.maxFeePerGas);
    const quotedTip = BigInt(quote.maxPriorityFeePerGas);
    if (quotedTip < 0n || quotedCap <= 0n || quotedTip > quotedCap || quotedCap >= 1n << 120n)
      throw new Error("Bundler returned invalid composer fee caps");
    if ((overrides.maxFeePerGas !== undefined && overrides.maxFeePerGas < quotedCap) ||
        (overrides.maxPriorityFeePerGas !== undefined && overrides.maxPriorityFeePerGas < quotedTip))
      throw new Error("Custom fees are below the current bundler quote. Increase them or leave them blank.");
    const finalTip = quotedTip > op.maxPriorityFeePerGas ? quotedTip : op.maxPriorityFeePerGas;
    const finalCap = quotedCap > op.maxFeePerGas ? quotedCap : op.maxFeePerGas;
    if (finalCap === op.maxFeePerGas && finalTip === op.maxPriorityFeePerGas) return op;
    // Reserve for the fee word and the overhead word it changes.
    overheadMinimum += 64n * 40n;
    return {
      ...op,
      maxFeePerGas: finalCap,
      maxPriorityFeePerGas: finalTip,
      preVerificationGas: gasOverride(overrides.preVerificationGas, overheadMinimum, "Pre-verification gas"),
    };
  }

  async function prepare(request: ExecuteRequest, original?: Readonly<Operation>) {
    const { permission = "0x", rootsHash, ownerLeaf, authorize } = request;
    const isOwner = ownerLeaf.keystore.signer.is_owner;
    const operation = await estimate(request, original);
    return authorizeOperation({
      chainId: config.chain.id,
      entryPoint: config.entryPoint,
      operation,
      authorize: async (context) => {
        const signature = await authorize({ ...context, stage: "final" });
        const length = (signature.proof.length - 2) / 2;
        if (
          !/^0x(?:[0-9a-fA-F]{2})+$/.test(signature.proof) ||
          length !== ACCOUNT_PROOF_BYTE_LENGTH ||
          signature.isOwner !== isOwner ||
          signature.permission.toLowerCase() !== permission.toLowerCase() ||
          signature.rootsHash !== rootsHash ||
          !/^0x[0-9a-fA-F]{64}$/.test(signature.nullifier)
        )
          throw new Error("Authorization differs from expected shape or inputs");
        return signature;
      },
    });
  }
  function checkedOperation(prepared: Awaited<ReturnType<typeof prepare>>) {
    // Retain the checked bytes across asynchronous persistence, including callers
    // replacing prepared.operation while that durable write is in flight.
    const operation = Object.freeze({ ...prepared.operation });
    const hash = getUserOperationHash({
      userOperation: operation,
      entryPointAddress: config.entryPoint,
      entryPointVersion: "0.8",
      chainId: config.chain.id,
    });
    if (hash !== prepared.userOpHash)
      throw new Error("Prepared operation was changed");
    return { operation, userOpHash: hash };
  }
  async function reprepare(
    prepared: Awaited<ReturnType<typeof prepare>>,
    request: ExecuteRequest,
  ) {
    const { operation: original } = checkedOperation(prepared);
    // Copy the caller's intent before any await. Keep both signed attempts in
    // recovery until chain reconciliation resolves this exact sender and nonce.
    const replacementRequest = {
      ...request, record: { ...request.record },
      ...("batch" in request ? { batch: request.batch.map(call => ({ ...call })) } : {}),
    };
    assertIntent(original, {
      sender: replacementRequest.record.aaAddress,
      callData: accountExecutionData(replacementRequest),
      ...(original.factory
        ? {
            factory: replacementRequest.record.factory,
            factoryData: factoryData(replacementRequest.record),
          }
        : {}),
    });
    const replacement = await prepare(replacementRequest, original);
    assertIntent(original, replacement.operation);
    assertNonce(original, replacement.operation.nonce);
    assertNonce(original, await readNonce(original.sender));
    const code = await clients.public.getCode({ address: original.sender });
    const deployed = !!code && code !== "0x";
    if (deployed !== !original.factory)
      throw new Error(
        "Account deployment changed while preparing replacement; reconcile pending operations",
      );
    return replacement;
  }
  function checkReceipt(
    operation: Operation,
    hash: Hex,
    receipt: UserOperationReceipt,
  ) {
    if (
      receipt.userOpHash !== hash ||
      !sameAddress(receipt.entryPoint, config.entryPoint) ||
      !sameAddress(receipt.sender, operation.sender) ||
      BigInt(receipt.nonce) !== operation.nonce ||
      receipt.receipt.status !== "success"
    )
      throw new Error("Bundler returned an inconsistent operation receipt");
    return requireSuccessfulReceipt(receipt);
  }
  async function receipt(prepared: Awaited<ReturnType<typeof prepare>>) {
    const { operation, userOpHash: hash } = checkedOperation(prepared);
    return checkReceipt(
      operation,
      hash,
      await clients.bundler.getUserOperationReceipt({ hash }),
    );
  }
  async function send(
    prepared: Awaited<ReturnType<typeof prepare>>,
    persist: (pending: PendingOperation) => Promise<void>,
  ) {
    const { operation, userOpHash: hash } = checkedOperation(prepared);
    await persist(
      serializePending(
        { operation, userOpHash: hash },
        config.chain.id,
        config.entryPoint,
      ),
    );
    const submitted = await clients.bundler.sendUserOperation({
      ...operation,
      entryPointAddress: config.entryPoint,
    });
    if (submitted !== hash)
      throw new Error("Bundler returned unexpected operation hash");
    return checkReceipt(
      operation,
      hash,
      await clients.bundler.waitForUserOperationReceipt({ hash }),
    );
  }
  return {
    createRecord,
    getFeeQuote,
    prepare: (request: ExecuteRequest) => prepare(request),
    reprepare,
    receipt,
    send,
    execute: async (
      request: ExecuteRequest,
      persist: (pending: PendingOperation) => Promise<void>,
    ) => send(await prepare(request), persist),
  };
}

export type PendingOperation = {
  chainId: number;
  entryPoint: Address;
  userOpHash: Hex;
  signatureHash: Hex;
  operation: Record<string, string>;
};
const quantityFields = new Set([
  "nonce",
  "callGasLimit",
  "verificationGasLimit",
  "preVerificationGas",
  "maxFeePerGas",
  "maxPriorityFeePerGas",
  "paymasterVerificationGasLimit",
  "paymasterPostOpGasLimit",
]);
const requiredOperationFields = [
  "sender",
  "nonce",
  "callData",
  "signature",
  "callGasLimit",
  "verificationGasLimit",
  "preVerificationGas",
  "maxFeePerGas",
  "maxPriorityFeePerGas",
];
const operationFields = new Set([
  ...requiredOperationFields,
  "factory",
  "factoryData",
  "paymaster",
  "paymasterData",
  "paymasterVerificationGasLimit",
  "paymasterPostOpGasLimit",
]);
export function serializePending(
  prepared: { operation: Operation; userOpHash: Hex },
  chainId: number,
  entryPoint: Address,
): PendingOperation {
  return {
    chainId,
    entryPoint,
    userOpHash: prepared.userOpHash,
    signatureHash: keccak256(prepared.operation.signature),
    operation: Object.fromEntries(
      Object.entries(prepared.operation)
        .filter(([, v]) => v !== undefined)
        .map(([k, v]) => [k, typeof v === "bigint" ? toHex(v) : String(v)]),
    ),
  };
}
export function restorePending(
  saved: PendingOperation,
  chainId: number,
  entryPoint: Address,
): { operation: Operation; userOpHash: Hex } {
  if (
    !saved ||
    typeof saved !== "object" ||
    saved.chainId !== chainId ||
    typeof saved.entryPoint !== "string" ||
    !sameAddress(saved.entryPoint, entryPoint)
  )
    throw new Error("Pending operation network mismatch");
  if (
    !/^0x[0-9a-fA-F]{64}$/.test(saved.userOpHash) ||
    !/^0x[0-9a-fA-F]{64}$/.test(saved.signatureHash) ||
    !saved.operation ||
    typeof saved.operation !== "object" ||
    Array.isArray(saved.operation)
  )
    throw new Error("Invalid pending operation");
  for (const name of requiredOperationFields)
    if (!Object.hasOwn(saved.operation, name))
      throw new Error(`Pending operation is missing ${name}`);
  for (const [name, value] of Object.entries(saved.operation)) {
    if (!operationFields.has(name) || typeof value !== "string")
      throw new Error("Invalid pending operation field");
    if (quantityFields.has(name)) {
      const bits =
        name === "nonce" || name === "preVerificationGas" ? 256n : 128n;
      if (
        !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(value) ||
        BigInt(value) >= 1n << bits
      )
        throw new Error(`Invalid pending operation quantity: ${name}`);
    } else if (["sender", "factory", "paymaster"].includes(name)) {
      if (!/^0x[0-9a-fA-F]{40}$/.test(value) || BigInt(value) === 0n)
        throw new Error(`Invalid pending operation address: ${name}`);
    } else if (!/^0x(?:[0-9a-fA-F]{2})*$/.test(value))
      throw new Error(`Invalid pending operation bytes: ${name}`);
  }
  if (
    ["factory", "factoryData"].some((name) =>
      Object.hasOwn(saved.operation, name),
    ) &&
    !["factory", "factoryData"].every((name) =>
      Object.hasOwn(saved.operation, name),
    )
  )
    throw new Error("Incomplete pending factory data");
  const paymasterNames = [
    "paymaster",
    "paymasterData",
    "paymasterVerificationGasLimit",
    "paymasterPostOpGasLimit",
  ];
  if (
    paymasterNames.some((name) => Object.hasOwn(saved.operation, name)) &&
    !paymasterNames.every((name) => Object.hasOwn(saved.operation, name))
  )
    throw new Error("Incomplete pending paymaster data");
  const operation = Object.fromEntries(
    Object.entries(saved.operation).map(([k, v]) => [
      k,
      quantityFields.has(k) ? BigInt(v) : v,
    ]),
  ) as unknown as Operation;
  if (keccak256(operation.signature) !== saved.signatureHash)
    throw new Error("Pending operation signature checksum mismatch");
  if (
    operation.maxPriorityFeePerGas > operation.maxFeePerGas ||
    operation.maxFeePerGas >= 1n << 120n ||
    operation.maxPriorityFeePerGas >= 1n << 120n
  )
    throw new Error("Invalid pending operation fees");
  const hash = getUserOperationHash({
    userOperation: operation,
    chainId,
    entryPointAddress: entryPoint,
    entryPointVersion: "0.8",
  });
  if (hash !== saved.userOpHash)
    throw new Error("Pending operation hash mismatch");
  return { operation: Object.freeze(operation), userOpHash: hash };
}
