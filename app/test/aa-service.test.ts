import { afterEach, expect, test } from "bun:test";
import {
  concat,
  decodeAbiParameters,
  decodeFunctionData,
  defineChain,
  encodeAbiParameters,
  encodeFunctionResult,
  getContractAddress,
  hashTypedData,
  keccak256,
  parseAbi,
  recoverTypedDataAddress,
  toHex,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { getUserOperationHash } from "viem/account-abstraction";
import { poseidon2Hash } from "@zkpassport/poseidon2";
import {
  ACCOUNT_PROOF_BYTE_LENGTH,
  accountExecutionData,
  createAAService,
  decodeAccountExecution,
  executionData,
  factoryData,
  restorePending,
  serializePending,
  UserOperationExecutionError,
  UserOperationNonceChangedError,
  type AARecord,
  type AAServiceConfig,
  type AccountCall,
  type AuthorizationContext,
  type ExecuteRequest,
  type HonkSignature,
  type Operation,
  type PendingOperation,
} from "../src/lib/aa";
import {
  accountAbi,
  accountFactoryAbi,
  entryPointAbi,
  honkSignatureParameters,
  permissionParameters,
} from "../src/lib/abi";
import {
  accountAddress,
  FIELD,
  type KeystoreLeafRecord,
} from "../src/lib/keystore";
import { errorText } from "../src/lib/errors";

const address = (n: number) =>
  `0x${n.toString(16).padStart(40, "0")}` as Address;
const ENTRY_POINT = address(1),
  FACTORY = address(2),
  IMPLEMENTATION = address(3);
const REGISTRY = address(4),
  VERIFIER = address(5),
  PAYMASTER = address(6),
  TARGET = address(7);
const SOURCE_CHAIN = 31338n;
const CHAIN = defineChain({
  id: 31337,
  name: "AA fixture",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: ["http://127.0.0.1"] } },
});
const wallet = privateKeyToAccount(`0x${"12".repeat(32)}`);
const metadataAbi = parseAbi([
  "function entryPoint() view returns (address)",
  "function verifier() view returns (address)",
]);
const rootsHash = 123n;
const leaf: KeystoreLeafRecord = {
  keystore: {
    eth_address: wallet.address,
    nullifying_public_key: "12",
    signer: {
      address: wallet.address,
      is_owner: true,
      ecdsa_enabled: true,
      auth_proof_vk_hash: "0",
      permission_hash: "0",
    },
  },
  epoch: "0",
  leafIndex: "0",
  nonce: "0",
  registryLeaf: "1",
};

function predictAccount(
  owner: Hex,
  chainId: bigint,
  nonce: bigint,
  implementation: Address,
) {
  return getContractAddress({
    opcode: "CREATE2",
    from: FACTORY,
    salt: keccak256(
      encodeAbiParameters(
        [{ type: "bytes32" }, { type: "uint256" }, { type: "uint256" }],
        [owner, chainId, nonce],
      ),
    ),
    bytecode: concat([
      "0x3d602d80600a3d3981f3363d3d373d3d3d363d73",
      implementation,
      "0x5af43d82803e903d91602b57fd5bf3",
    ]),
  });
}

type RpcOperation = Record<string, string>;
type Call = { endpoint: string; method: string; params: unknown[] };
const cleanups: (() => void)[] = [];
afterEach(() => {
  for (const stop of cleanups.splice(0)) stop();
});

// Real viem and permissionless clients exercise their request serializers against
// this deterministic RPC fixture. It creates no chain, deployment or transaction.
function fixture(configOverrides: Partial<AAServiceConfig> = {}) {
  const events: string[] = [],
    calls: Call[] = [],
    sent: RpcOperation[] = [];
  const owners = new Map<string, Hex>();
  const state = {
    deployed: false,
    publicChainId: CHAIN.id,
    bundlerChainId: CHAIN.id,
    entryPoints: [ENTRY_POINT] as Address[],
    metadataEntryPoint: ENTRY_POINT,
    metadataVerifier: VERIFIER,
    metadataRegistry: REGISTRY,
    metadataSourceChain: SOURCE_CHAIN,
    ownerOverride: undefined as Hex | undefined,
    predictedOverride: undefined as Address | undefined,
    nonce: 17n,
    maxFeePerGas: 100n,
    maxPriorityFeePerGas: 2n,
    expectedRootsHash: rootsHash,
    receiptSuccess: true,
    receiptMissing: false,
    failSend: false,
    rejectComposerFee: false,
    failEstimate: false,
    failComposerQuote: false,
    composerFees: { maxFeePerGas: "0xc8", maxPriorityFeePerGas: "0x32" },
    wrongSubmittedHash: false,
    isFinal: false,
    legacyPaymaster: false,
    invalidPaymasterGas: false,
    receiptOverride: {} as Record<string, unknown>,
    gasChecks: {} as Partial<
      Record<
        | "callGasLimit"
        | "verificationGasLimit"
        | "preVerificationGas"
        | "paymasterVerificationGasLimit"
        | "paymasterPostOpGasLimit",
        bigint
      >
    >,
  };
  let estimateCount = 0;
  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(request) {
      const rpc = (await request.json()) as {
        id: number;
        method: string;
        params?: unknown[];
      };
      const endpoint = new URL(request.url).pathname;
      const params = rpc.params ?? [];
      calls.push({ endpoint, method: rpc.method, params });
      events.push(`${endpoint}:${rpc.method}`);
      const result = (value: unknown) =>
        Response.json({ jsonrpc: "2.0", id: rpc.id, result: value });
      const error = (message: string) =>
        Response.json({
          jsonrpc: "2.0",
          id: rpc.id,
          error: { code: -32500, message },
        });
      try {
        switch (rpc.method) {
          case "eth_chainId":
            return result(
              toHex(
                endpoint === "/bundler"
                  ? state.bundlerChainId
                  : state.publicChainId,
              ),
            );
          case "eth_supportedEntryPoints":
            return result(state.entryPoints);
          case "eth_getCode":
            return result(state.deployed ? "0x6000" : "0x");
          case "eth_call": {
            const tx = params[0] as { to: Address; data: Hex };
            if (tx.to.toLowerCase() === FACTORY.toLowerCase()) {
              const decoded = decodeFunctionData({
                abi: accountFactoryAbi,
                data: tx.data,
              });
              expect(decoded.functionName).toBe("getAddress");
              const [implementation, owner, chainId, nonce] = decoded.args;
              const predicted = predictAccount(
                owner,
                chainId,
                nonce,
                implementation,
              );
              owners.set(predicted.toLowerCase(), owner);
              return result(
                encodeFunctionResult({
                  abi: accountFactoryAbi,
                  functionName: "getAddress",
                  result: state.predictedOverride ?? predicted,
                }),
              );
            }
            if (tx.to.toLowerCase() === ENTRY_POINT.toLowerCase()) {
              const decoded = decodeFunctionData({
                abi: entryPointAbi,
                data: tx.data,
              });
              expect(decoded.functionName).toBe("getNonce");
              expect(decoded.args[1]).toBe(0n);
              return result(
                encodeFunctionResult({
                  abi: entryPointAbi,
                  functionName: "getNonce",
                  result: state.nonce,
                }),
              );
            }
            const decoded = decodeFunctionData({
              abi: [...accountAbi, ...metadataAbi],
              data: tx.data,
            });
            if (decoded.functionName === "entryPoint")
              return result(
                encodeFunctionResult({
                  abi: metadataAbi,
                  functionName: "entryPoint",
                  result: state.metadataEntryPoint,
                }),
              );
            if (decoded.functionName === "verifier")
              return result(
                encodeFunctionResult({
                  abi: metadataAbi,
                  functionName: "verifier",
                  result: state.metadataVerifier,
                }),
              );
            if (decoded.functionName === "registry")
              return result(
                encodeFunctionResult({
                  abi: accountAbi,
                  functionName: "registry",
                  result: [
                    state.metadataRegistry,
                    tx.to.toLowerCase() === IMPLEMENTATION.toLowerCase()
                      ? 0n
                      : state.metadataSourceChain,
                  ],
                }),
              );
            if (decoded.functionName === "owner")
              return result(
                encodeFunctionResult({
                  abi: accountAbi,
                  functionName: "owner",
                  result:
                    state.ownerOverride ?? owners.get(tx.to.toLowerCase())!,
                }),
              );
            throw new Error("Unexpected contract method");
          }
          case "eth_getBlockByNumber":
            return result({
              number: "0x1",
              hash: toHex(1n, { size: 32 }),
              timestamp: "0x3e8",
              transactions: [],
            });
          case "pimlico_getUserOperationGasPrice": {
            const fees = {
              maxFeePerGas: toHex(state.maxFeePerGas),
              maxPriorityFeePerGas: toHex(state.maxPriorityFeePerGas),
            };
            return result({ slow: fees, standard: fees, fast: fees });
          }
          case "pm_getPaymasterStubData": {
            expect(params[1]).toBe(ENTRY_POINT);
            expect(params[2]).toBe(toHex(CHAIN.id));
            if (state.legacyPaymaster)
              return result({ paymasterAndData: "0xabcd" });
            return result({
              paymaster: PAYMASTER,
              paymasterData: "0x0000",
              paymasterVerificationGasLimit: state.invalidPaymasterGas
                ? "-1"
                : "0xea60",
              paymasterPostOpGasLimit: "0x1388",
              sponsor: { name: "Fixture" },
              isFinal: state.isFinal,
              nonce: "0xdead",
            });
          }
          case "pm_getPaymasterData": {
            expect(params[1]).toBe(ENTRY_POINT);
            expect(params[2]).toBe(toHex(CHAIN.id));
            return result({
              paymaster: PAYMASTER,
              paymasterData: "0x123456",
              paymasterVerificationGasLimit: "0xea60",
              paymasterPostOpGasLimit: "0x1388",
              callData: "0xdead",
            });
          }
          case "eth_estimateUserOperationGas": {
            estimateCount++;
            if (state.failEstimate) return error("Simulation rejected");
            expect(params[1]).toBe(ENTRY_POINT);
            const operation = params[0] as RpcOperation;
            const [signature] = decodeAbiParameters(
              honkSignatureParameters,
              operation.signature as Hex,
            );
            // Every simulation, including final sponsorship checks, uses the dummy.
            expect(signature.proof).toBe(
              `0x${"01".repeat(ACCOUNT_PROOF_BYTE_LENGTH)}`,
            );
            expect(signature.nullifier).toBe(`0x${"01".repeat(32)}`);
            expect(signature.rootsHash).toBe(state.expectedRootsHash);
            const gas = {
              callGasLimit: 40000n,
              verificationGasLimit: 800000n,
              preVerificationGas: 30000n,
              ...(operation.paymaster
                ? {
                    paymasterVerificationGasLimit: 60000n,
                    paymasterPostOpGasLimit: 5000n,
                  }
                : {}),
              ...(estimateCount > 1 ? state.gasChecks : {}),
            };
            return result(
              Object.fromEntries(
                Object.entries(gas).map(([key, value]) => [key, toHex(value)]),
              ),
            );
          }
          case "eez_getUserOperationFeeQuote": {
            expect(params[1]).toBe(ENTRY_POINT);
            if (state.failComposerQuote) return error("Composer quote unavailable");
            return result(state.composerFees);
          }
          case "eth_sendUserOperation": {
            expect(params[1]).toBe(ENTRY_POINT);
            const operation = params[0] as RpcOperation;
            sent.push(structuredClone(operation));
            if (state.rejectComposerFee) return Response.json({
              jsonrpc: "2.0", id: rpc.id,
              error: { code: -32003, message: "Composer declined fee", data: { code: "l1_tip_underfunded" } },
            });
            if (state.failSend)
              return error(
                "Submission outcome unknown; retry identical operation",
              );
            const prepared = restorePending(
              {
                chainId: CHAIN.id,
                entryPoint: ENTRY_POINT,
                operation,
                userOpHash: operationHash(operation),
                signatureHash: keccak256(operation.signature as Hex),
              },
              CHAIN.id,
              ENTRY_POINT,
            );
            return result(
              state.wrongSubmittedHash
                ? toHex(0n, { size: 32 })
                : prepared.userOpHash,
            );
          }
          case "eth_getUserOperationReceipt":
            return result(
              state.receiptMissing
                ? null
                : {
                    userOpHash: params[0],
                    entryPoint: ENTRY_POINT,
                    sender: sent.at(-1)?.sender,
                    nonce: toHex(state.nonce),
                    success: state.receiptSuccess,
                    actualGasCost: "0x123",
                    actualGasUsed: "0x456",
                    logs: [],
                    receipt: {
                      transactionHash: toHex(99n, { size: 32 }),
                      blockHash: toHex(1n, { size: 32 }),
                      blockNumber: "0x1",
                      transactionIndex: "0x0",
                      from: address(10),
                      to: ENTRY_POINT,
                      cumulativeGasUsed: "0x456",
                      gasUsed: "0x456",
                      effectiveGasPrice: "0x2",
                      contractAddress: null,
                      logs: [],
                      logsBloom: `0x${"00".repeat(256)}`,
                      status: "0x1",
                      type: "0x2",
                    },
                    ...state.receiptOverride,
                  },
            );
          default:
            throw new Error(`Unexpected RPC ${endpoint}:${rpc.method}`);
        }
      } catch (cause) {
        return error(cause instanceof Error ? cause.message : String(cause));
      }
    },
  });
  cleanups.push(() => server.stop(true));
  const base = `http://127.0.0.1:${server.port}`;
  const config: AAServiceConfig = {
    chain: CHAIN,
    rpcUrl: `${base}/public`,
    bundlerUrl: `${base}/bundler`,
    pimlicoUrl: `${base}/pimlico`,
    entryPoint: ENTRY_POINT,
    registryProxy: REGISTRY,
    sourceChainId: SOURCE_CHAIN,
    factory: FACTORY,
    implementation: IMPLEMENTATION,
    verifier: VERIFIER,
    ...configOverrides,
  };
  const service = createAAService(config);
  return { state, calls, events, sent, service, config };
}

function operationHash(rpc: RpcOperation) {
  const quantities = [
    "nonce",
    "callGasLimit",
    "verificationGasLimit",
    "preVerificationGas",
    "maxFeePerGas",
    "maxPriorityFeePerGas",
    "paymasterVerificationGasLimit",
    "paymasterPostOpGasLimit",
  ];
  const operation = Object.fromEntries(
    Object.entries(rpc).map(([name, value]) => [
      name,
      quantities.includes(name) ? BigInt(value) : value,
    ]),
  ) as Operation;
  return getUserOperationHash({
    userOperation: operation,
    chainId: CHAIN.id,
    entryPointAddress: ENTRY_POINT,
    entryPointVersion: "0.8",
  });
}

type Fixture = ReturnType<typeof fixture>;
async function record(f: Fixture) {
  return f.service.createRecord(accountAddress(leaf.keystore).toString(), 9n);
}
type Authorization = AuthorizationContext & { stage: "final" };
function request(
  f: Fixture,
  r: AARecord,
  overrides: Partial<ExecuteRequest> = {},
) {
  const signed: Authorization[] = [];
  const input: ExecuteRequest & AccountCall = {
    record: r,
    ownerLeaf: leaf,
    target: TARGET,
    value: 1234n,
    data: "0x11223344",
    rootsHash,
    authorize: async (context) => {
      f.events.push(`authorize:${context.stage}`);
      signed.push(context);
      expect(Object.isFrozen(context.operation)).toBe(true);
      expect(hashTypedData(context.typedData)).toBe(context.userOpHash);
      expect(context.typedData.domain).toEqual({
        name: "ERC4337",
        version: "1",
        chainId: CHAIN.id,
        verifyingContract: ENTRY_POINT,
      });
      const walletSignature = await wallet.signTypedData(context.typedData);
      expect(
        (
          await recoverTypedDataAddress({
            ...context.typedData,
            signature: walletSignature,
          })
        ).toLowerCase(),
      ).toBe(wallet.address.toLowerCase());
      return {
        proof: `0x${context.userOpHash.slice(2).repeat(ACCOUNT_PROOF_BYTE_LENGTH / 32)}`,
        isOwner: input.ownerLeaf.keystore.signer.is_owner,
        nullifier: toHex(
          poseidon2Hash([
            31n,
            BigInt(r.keystoreAccount),
            BigInt(r.blinding),
            BigInt(context.userOpHash) >> 128n,
            BigInt(context.userOpHash) & ((1n << 128n) - 1n),
          ]),
          { size: 32 },
        ),
        rootsHash: input.rootsHash,
        permission: input.permission ?? "0x",
      };
    },
    ...overrides,
  };
  return { input, signed };
}

function rpcCalls(f: Fixture, method: string) {
  return f.calls.filter((call) => call.method === method);
}
function encodePermission(
  options: Partial<{
    account: Address;
    chainId: bigint;
    startTime: bigint;
    endTime: bigint;
    callData: Hex;
  }> = {},
) {
  return encodeAbiParameters(permissionParameters, [
    {
      account: address(100),
      chainId: 0n,
      startTime: 0n,
      endTime: 0n,
      callData: "0x",
      ...options,
    },
  ]);
}
function withPermission(permission: Hex, isOwner = false): KeystoreLeafRecord {
  return {
    ...leaf,
    keystore: {
      ...leaf.keystore,
      signer: {
        ...leaf.keystore.signer,
        is_owner: isOwner,
        permission_hash: BigInt(keccak256(permission).slice(0, 42)).toString(),
      },
    },
  };
}

test("account creation stores nonzero random blinding and counterfactual factory initialization without deploying", async () => {
  const f = fixture(),
    r = await record(f);
  expect(BigInt(r.blinding)).toBeGreaterThan(0n);
  expect(BigInt(r.blinding)).toBeLessThan(FIELD);
  expect(BigInt(r.accountAddress)).toBe(
    poseidon2Hash([BigInt(r.keystoreAccount), BigInt(r.blinding)]),
  );
  expect(r.accountAddress).not.toBe(r.keystoreAccount);
  const { functionName, args } = decodeFunctionData({
    abi: accountFactoryAbi,
    data: factoryData(r),
  });
  expect(functionName).toBe("createAccount");
  expect(args).toEqual([
    IMPLEMENTATION,
    toHex(BigInt(r.accountAddress), { size: 32 }),
    SOURCE_CHAIN,
    9n,
  ]);
  expect(r.aaAddress).toBe(predictAccount(args[1], args[2], args[3], args[0]));
  expect(f.calls.map((call) => call.method)).toEqual([
    "eth_chainId",
    "eth_call",
  ]);
  const second = await record(f);
  expect(second.blinding).not.toBe(r.blinding);
  expect(second.aaAddress).not.toBe(r.aaAddress);
});

test("account creation rejects the wrong execution RPC chain before deriving a fundable address", async () => {
  const f = fixture();
  f.state.publicChainId++;
  await expect(record(f)).rejects.toThrow("Execution chain mismatch");
  expect(f.calls.map((call) => call.method)).toEqual(["eth_chainId"]);
  expect(f.sent).toHaveLength(0);
});

test.each(["ff", "00", "00ff"])(
  "dummy calldata reserve covers final proof/nullifier with %s bytes",
  async (pattern) => {
    const expectedReserve = 1320n;
    const f = fixture(),
      r = await record(f),
      { input } = request(f, r);
    const authorize = input.authorize;
    input.authorize = async (context) => {
      const signature = await authorize(context);
      return {
        ...signature,
        proof: `0x${pattern.repeat((ACCOUNT_PROOF_BYTE_LENGTH * 2) / pattern.length)}` as Hex,
        nullifier: `0x${pattern.repeat(64 / pattern.length)}` as Hex,
      };
    };
    const prepared = await f.service.prepare(input);
    expect(prepared.operation.preVerificationGas - 30000n).toBe(
      expectedReserve,
    );
    const estimatedSignature = (
      rpcCalls(f, "eth_estimateUserOperationGas")[0].params[0] as RpcOperation
    ).signature as Hex;
    const parameters = [
      { type: "bytes32" },
      { type: "uint256" },
      { type: "bytes" },
    ] as const;
    const before = encodeAbiParameters(parameters, [
      concat([toHex(800000n, { size: 16 }), toHex(40000n, { size: 16 })]),
      30000n,
      estimatedSignature,
    ]);
    const after = encodeAbiParameters(parameters, [
      concat([
        toHex(prepared.operation.verificationGasLimit, { size: 16 }),
        toHex(40000n, { size: 16 }),
      ]),
      prepared.operation.preVerificationGas,
      prepared.operation.signature,
    ]);
    const floorCost = (data: Hex) => {
      let gas = 0n;
      for (let i = 2; i < data.length; i += 2)
        gas += data.slice(i, i + 2) === "00" ? 10n : 40n;
      return gas;
    };
    expect(expectedReserve).toBeGreaterThanOrEqual(
      floorCost(after) - floorCost(before),
    );
    expect(f.sent).toHaveLength(0);
  },
);

test.each([false, true])(
  "simulation failure with sponsorship=%s never requests authorization or submits",
  async (sponsor) => {
    const f = fixture(),
      r = await record(f),
      { input, signed } = request(f, r, { sponsor });
    f.state.failEstimate = true;
    await expect(f.service.prepare(input)).rejects.toThrow("Simulation rejected");
    expect(signed).toHaveLength(0);
    expect(f.sent).toHaveLength(0);
  },
);

test("real service simulates with a dummy proof, authorizes once after gas finalization and submits the exact persisted operation", async () => {
  const f = fixture(),
    r = await record(f),
    { input, signed } = request(f, r);
  const prepared = await f.service.prepare(input);
  expect(signed.map((context) => context.stage)).toEqual(["final"]);
  expect(prepared.userOpHash).toBe(signed[0].userOpHash);
  expect(prepared.operation).toMatchObject({
    sender: r.aaAddress,
    nonce: 17n,
    factory: FACTORY,
    factoryData: factoryData(r),
    callData: executionData(TARGET, 1234n, "0x11223344"),
    maxFeePerGas: 100n,
    maxPriorityFeePerGas: 2n,
    callGasLimit: 40000n,
    verificationGasLimit: 3000000n,
  });
  expect(prepared.operation.preVerificationGas).toBeGreaterThanOrEqual(
    30000n + 32n * 40n,
  );
  expect(prepared.operation.preVerificationGas).toBeLessThanOrEqual(
    30000n + 112n * 40n,
  );
  const estimate = rpcCalls(f, "eth_estimateUserOperationGas")[0]
    .params[0] as RpcOperation;
  expect(estimate.callGasLimit).toBeUndefined();
  expect(estimate.verificationGasLimit).toBeUndefined();
  expect(estimate.preVerificationGas).toBeUndefined();
  const [estimateSignature] = decodeAbiParameters(
    honkSignatureParameters,
    estimate.signature as Hex,
  );
  const [finalSignature] = decodeAbiParameters(
    honkSignatureParameters,
    prepared.operation.signature,
  );
  expect(estimateSignature.proof).toBe(
    `0x${"01".repeat(ACCOUNT_PROOF_BYTE_LENGTH)}`,
  );
  expect(finalSignature.proof).toBe(
    `0x${signed[0].userOpHash.slice(2).repeat(ACCOUNT_PROOF_BYTE_LENGTH / 32)}`,
  );
  expect(finalSignature.proof).not.toBe(estimateSignature.proof);
  expect(finalSignature.nullifier).not.toBe(estimateSignature.nullifier);
  const { signature: ignored, ...signedFields } = signed[0].operation;
  const { signature: finalBytes, ...submittedFields } = prepared.operation;
  expect(submittedFields).toEqual(signedFields);
  expect(finalBytes).not.toBe(ignored);
  let saved: PendingOperation | undefined;
  const receipt = await f.service.send(prepared, async (pending) => {
    f.events.push("persist");
    saved = JSON.parse(JSON.stringify(pending));
  });
  expect(receipt.success).toBe(true);
  expect(receipt.userOpHash).toBe(prepared.userOpHash);
  expect(f.sent[0]).toEqual(saved!.operation);
  expect(restorePending(saved!, CHAIN.id, ENTRY_POINT).operation).toEqual(
    prepared.operation,
  );
  expect(
    f.events.indexOf("/pimlico:pimlico_getUserOperationGasPrice"),
  ).toBeLessThan(
    f.events.indexOf("/bundler:eth_estimateUserOperationGas"),
  );
  expect(
    f.events.indexOf("/bundler:eth_estimateUserOperationGas"),
  ).toBeLessThan(f.events.indexOf("authorize:final"));
  expect(f.events.indexOf("authorize:final")).toBeLessThan(
    f.events.indexOf("persist"),
  );
  expect(f.events.indexOf("persist")).toBeLessThan(
    f.events.indexOf("/bundler:eth_sendUserOperation"),
  );
  expect(rpcCalls(f, "pm_getPaymasterStubData")).toHaveLength(0);
});

for (const deployed of [false, true]) {
  test(`execution metadata uses the registry proxy for ${deployed ? "deployed" : "counterfactual"} accounts`, async () => {
    const proxy = address(8);
    const f = fixture({ registryProxy: proxy });
    const r = await record(f);
    f.state.deployed = deployed;
    f.state.metadataRegistry = proxy;
    const prepared = await f.service.prepare(request(f, r).input);
    expect(prepared.operation.sender).toBe(r.aaAddress);
    expect(r.sourceChainId).toBe(SOURCE_CHAIN.toString());

    // The original RollupX address must not pass as the execution-chain proxy.
    f.state.metadataRegistry = REGISTRY;
    await expect(f.service.prepare(request(f, r).input)).rejects.toThrow("Account metadata mismatch");
  });
}

test("deployed accounts omit factory fields and validate initialized owner and source metadata", async () => {
  const f = fixture(),
    r = await record(f);
  f.state.deployed = true;
  const prepared = await f.service.prepare(request(f, r).input);
  expect(prepared.operation.factory).toBeUndefined();
  expect(prepared.operation.factoryData).toBeUndefined();
  const metadataReads = rpcCalls(f, "eth_call").filter(
    (call) =>
      (call.params[0] as { to: Address }).to.toLowerCase() ===
      r.aaAddress.toLowerCase(),
  );
  expect(metadataReads).toHaveLength(4);
  f.state.ownerOverride = toHex(1n, { size: 32 });
  await expect(f.service.prepare(request(f, r).input)).rejects.toThrow(
    "Account owner mismatch",
  );
  f.state.ownerOverride = undefined;
  f.state.metadataSourceChain++;
  await expect(f.service.prepare(request(f, r).input)).rejects.toThrow(
    "Account metadata mismatch",
  );
});

test.each([
  "metadataEntryPoint",
  "metadataVerifier",
  "metadataRegistry",
] as const)(
  "rejects incorrect %s on the undeployed implementation before authorization",
  async (key) => {
    const f = fixture(),
      r = await record(f);
    f.state[key] = address(100);
    const { input, signed } = request(f, r);
    await expect(f.service.prepare(input)).rejects.toThrow(
      "Account metadata mismatch",
    );
    expect(signed).toHaveLength(0);
    expect(rpcCalls(f, "eth_estimateUserOperationGas")).toHaveLength(0);
  },
);

test.each(["publicChainId", "bundlerChainId", "entryPoints"] as const)(
  "rejects incorrect %s before wallet authorization",
  async (key) => {
    const f = fixture(),
      r = await record(f);
    if (key === "entryPoints") f.state.entryPoints = [address(100)];
    else f.state[key]++;
    const { input, signed } = request(f, r);
    await expect(f.service.prepare(input)).rejects.toThrow(
      key === "entryPoints"
        ? "Bundler EntryPoint mismatch"
        : "Execution chain mismatch",
    );
    expect(signed).toHaveLength(0);
  },
);

test.each([
  "factory",
  "implementation",
  "sourceChainId",
  "blinding",
  "accountAddress",
  "aaAddress",
  "keystoreAccount",
] as const)("rejects corrupted account record %s", async (field) => {
  const f = fixture(),
    r = await record(f);
  const corrupt = {
    ...r,
    [field]: ["factory", "implementation", "aaAddress"].includes(field)
      ? address(100)
      : "1",
  };
  const { input, signed } = request(f, corrupt);
  await expect(f.service.prepare(input)).rejects.toThrow();
  expect(signed).toHaveLength(0);
  expect(rpcCalls(f, "eth_sendUserOperation")).toHaveLength(0);
});

test("owner permissions must hash to the owner signer leaf too", async () => {
  const f = fixture(),
    r = await record(f);
  const permission = encodePermission({ account: r.aaAddress });
  await expect(
    f.service.prepare(request(f, r, { permission }).input),
  ).rejects.toThrow("Permission does not match signer leaf");
  await expect(
    f.service.prepare(
      request(f, r, { ownerLeaf: withPermission(permission, true) }).input,
    ),
  ).rejects.toThrow("Permission does not match signer leaf");
  const prepared = await f.service.prepare(
    request(f, r, { ownerLeaf: withPermission(permission, true), permission })
      .input,
  );
  const [signature] = decodeAbiParameters(
    honkSignatureParameters,
    prepared.operation.signature,
  );
  expect(signature.isOwner).toBe(true);
  expect(signature.permission).toBe(permission);
});

test.each(["0x", "selector", "exact"] as const)(
  "permissioned signer accepts matching %s execute calldata scope",
  async (scope) => {
    const f = fixture(),
      r = await record(f);
    const callData = executionData(TARGET, 1234n, "0x11223344");
    const permission = encodePermission({
      account: r.aaAddress,
      chainId: BigInt(CHAIN.id),
      startTime: 1000n,
      endTime: 1000n,
      callData:
        scope === "selector"
          ? (callData.slice(0, 10) as Hex)
          : scope === "exact"
            ? callData
            : "0x",
    });
    const prepared = await f.service.prepare(
      request(f, r, { permission, ownerLeaf: withPermission(permission) })
        .input,
    );
    const [signature] = decodeAbiParameters(
      honkSignatureParameters,
      prepared.operation.signature,
    );
    expect(signature.isOwner).toBe(false);
    expect(signature.permission).toBe(permission);
  },
);

test.each([
  "account",
  "chainId",
  "startTime",
  "endTime",
  "short",
  "selector",
  "exact",
] as const)(
  "permissioned signer rejects invalid %s scope before proving",
  async (reason) => {
    const f = fixture(),
      r = await record(f);
    const invalid =
      reason === "account"
        ? { account: TARGET }
        : reason === "chainId"
          ? { chainId: 1n }
          : reason === "startTime"
            ? { startTime: 1001n }
            : reason === "endTime"
              ? { endTime: 999n }
              : {
                  callData:
                    reason === "short"
                      ? ("0x1234" as Hex)
                      : reason === "selector"
                        ? ("0x12345678" as Hex)
                        : executionData(TARGET, 1235n, "0x11223344"),
                };
    const permission = encodePermission({ account: r.aaAddress, ...invalid });
    const { input, signed } = request(f, r, {
      permission,
      ownerLeaf: withPermission(permission),
    });
    await expect(f.service.prepare(input)).rejects.toThrow();
    expect(signed).toHaveLength(0);
  },
);

test("sponsorship final data and checked gas precede final proof, with provider metadata excluded from the operation", async () => {
  const f = fixture(),
    r = await record(f),
    context = { policyId: "fixture-policy" };
  const { input, signed } = request(f, r, {
    sponsor: true,
    paymasterContext: context,
  });
  const prepared = await f.service.prepare(input);
  expect(prepared.operation).toMatchObject({
    nonce: 17n,
    paymaster: PAYMASTER,
    paymasterData: "0x123456",
    paymasterVerificationGasLimit: 60000n,
    paymasterPostOpGasLimit: 5000n,
    callData: executionData(TARGET, 1234n, "0x11223344"),
  });
  expect(prepared.operation).not.toHaveProperty("sponsor");
  expect(prepared.operation).not.toHaveProperty("isFinal");
  expect(signed).toHaveLength(1);
  expect(signed[0].operation.paymasterData).toBe("0x123456");
  expect(rpcCalls(f, "pm_getPaymasterStubData")[0].params[3]).toEqual(context);
  expect(rpcCalls(f, "pm_getPaymasterData")[0].params[3]).toEqual(context);
  const ordering = f.events.filter((event) =>
    [
      "authorize:final",
      "/pimlico:pm_getPaymasterStubData",
      "/pimlico:pm_getPaymasterData",
      "/bundler:eth_estimateUserOperationGas",
    ].includes(event),
  );
  expect(ordering).toEqual([
    "/pimlico:pm_getPaymasterStubData",
    "/bundler:eth_estimateUserOperationGas",
    "/pimlico:pm_getPaymasterData",
    "/bundler:eth_estimateUserOperationGas",
    "authorize:final",
  ]);
  let saved: PendingOperation | undefined;
  await f.service.send(prepared, async (pending) => {
    saved = pending;
  });
  expect(f.sent[0]).toEqual(saved!.operation);
  expect(
    restorePending(JSON.parse(JSON.stringify(saved)), CHAIN.id, ENTRY_POINT)
      .operation,
  ).toEqual(prepared.operation);
});

test("isFinal paymaster stubs skip final-data RPC and preserve the stub sponsorship", async () => {
  const f = fixture(),
    r = await record(f);
  f.state.isFinal = true;
  const prepared = await f.service.prepare(
    request(f, r, { sponsor: true }).input,
  );
  expect(prepared.operation.paymasterData).toBe("0x0000");
  expect(rpcCalls(f, "pm_getPaymasterData")).toHaveLength(0);
  expect(rpcCalls(f, "eth_estimateUserOperationGas")).toHaveLength(2);
});

test.each([
  "callGasLimit",
  "verificationGasLimit",
  "preVerificationGas",
  "paymasterVerificationGasLimit",
  "paymasterPostOpGasLimit",
] as const)(
  "insufficient final sponsorship %s aborts before final signing",
  async (field) => {
    const f = fixture(),
      r = await record(f);
    f.state.gasChecks[field] = 10000000n;
    const { input, signed } = request(f, r, { sponsor: true });
    await expect(f.service.prepare(input)).rejects.toThrow(
      "Final sponsorship gas is insufficient",
    );
    expect(signed).toHaveLength(0);
    expect(f.sent).toHaveLength(0);
  },
);

test.each([400000n, 4000000n])(
  "deployment verification gas floor %s is applied before sponsorship and final signature",
  async (floor) => {
    const f = fixture({ verificationGasFloor: floor }),
      r = await record(f),
      { input, signed } = request(f, r, { sponsor: true });
    const prepared = await f.service.prepare(input);
    const expected = floor > 800000n ? floor : 800000n;
    expect(prepared.operation.verificationGasLimit).toBe(expected);
    expect(signed[0].operation.verificationGasLimit).toBe(expected);
    expect(
      (rpcCalls(f, "pm_getPaymasterData")[0].params[0] as RpcOperation)
        .verificationGasLimit,
    ).toBe(toHex(expected));
  },
);

test.each([0n, -1n, 1n << 128n])(
  "invalid verification gas floor %s is rejected",
  (floor) => {
    expect(() => fixture({ verificationGasFloor: floor })).toThrow(
      "Invalid verification gas floor",
    );
  },
);

test("plain ETH transfers use smaller starting gas limits at the quoted fee", async () => {
  const f = fixture({
    verificationGasFloor: 500_000n,
    transferVerificationGasLimit: 1_000_000n,
  });
  const r = await record(f);
  const { input } = request(f, r, {
    target: `0x${"44".repeat(20)}`,
    value: 1_000n,
    data: "0x",
  });
  const prepared = await f.service.prepare(input);
  expect(rpcCalls(f, "eth_estimateUserOperationGas")[0].params[0]).toMatchObject({
    callGasLimit: toHex(75_000n),
    verificationGasLimit: toHex(1_000_000n),
    maxFeePerGas: toHex(f.state.maxFeePerGas),
  });
  expect(prepared.operation.callGasLimit).toBe(40_000n);
  expect(prepared.operation.verificationGasLimit).toBe(800_000n);

  await f.service.prepare({ ...input, data: "0x12345678" });
  const contractEstimate = rpcCalls(f, "eth_estimateUserOperationGas")[1].params[0] as RpcOperation;
  expect(contractEstimate.callGasLimit).toBeUndefined();
  expect(contractEstimate.verificationGasLimit).toBeUndefined();
});

test("ordered batch calls share dummy-proof estimation and one final approval", async () => {
  const f = fixture({ composerFeeQuotes: true, transferVerificationGasLimit: 3_000_000n });
  const batch = [
    { target: TARGET, value: 1000n, data: "0x" },
    { target: address(23), value: 0n, data: "0x11223344" },
  ] as const;
  const { input, signed } = request(f, await record(f), { batch });
  const prepared = await f.service.prepare(input);
  expect(decodeFunctionData({ abi: accountAbi, data: prepared.operation.callData })).toEqual({
    functionName: "executeBatch", args: [batch],
  });
  const estimate = rpcCalls(f, "eth_estimateUserOperationGas")[0].params[0] as RpcOperation;
  expect(estimate.callData).toBe(prepared.operation.callData);
  expect(estimate.callGasLimit).toBeUndefined();
  expect(estimate.verificationGasLimit).toBeUndefined();
  expect(signed).toHaveLength(1);
  expect(signed[0].operation.callData).toBe(prepared.operation.callData);
  await f.service.send(prepared, async () => {});
  expect(f.sent).toHaveLength(1);
  expect(f.sent[0].callData).toBe(prepared.operation.callData);
});

test("a batch matches an exact batch permission and refresh keeps the saved call order", async () => {
  const f = fixture(), r = await record(f);
  const batch = [
    { target: TARGET, value: 10n, data: "0x" },
    { target: address(23), value: 20n, data: "0x" },
  ] as const;
  const callData = accountExecutionData({ batch });
  const permission = encodePermission({ account: r.aaAddress, callData });
  const signer = { permission, ownerLeaf: withPermission(permission) };
  const original = await f.service.prepare(request(f, r, { ...signer, batch }).input);
  const saved = serializePending(original, CHAIN.id, ENTRY_POINT);
  const restored = restorePending(saved, CHAIN.id, ENTRY_POINT);
  expect(decodeAccountExecution(restored.operation.callData)).toEqual({ batch });
  const refreshed = await f.service.reprepare(restored, request(f, r, {
    ...signer, ...decodeAccountExecution(restored.operation.callData),
  }).input);
  expect(refreshed.operation.callData).toBe(callData);
  const { input, signed } = request(f, r, { ...signer, batch: [...batch].reverse() });
  await expect(f.service.reprepare(restored, input)).rejects.toThrow("changes pending intent");
  await expect(f.service.prepare(input)).rejects.toThrow("Execution does not match permission");
  expect(signed).toHaveLength(0);
});

test("composer fee increases are quoted with the dummy proof before the sole authorization", async () => {
  const f = fixture({ composerFeeQuotes: true });
  const r = await record(f);
  const { input, signed } = request(f, r);
  const prepared = await f.service.prepare(input);
  expect(signed).toHaveLength(1);
  const quoted = rpcCalls(f, "eez_getUserOperationFeeQuote")[0].params[0] as RpcOperation;
  const [authorization] = decodeAbiParameters(honkSignatureParameters, quoted.signature as Hex);
  expect(authorization.proof).toBe(`0x${"01".repeat(ACCOUNT_PROOF_BYTE_LENGTH)}`);
  expect(authorization.nullifier).toBe(`0x${"01".repeat(32)}`);
  expect(f.events.indexOf("/bundler:eth_estimateUserOperationGas")).toBeLessThan(f.events.indexOf("/bundler:eez_getUserOperationFeeQuote"));
  expect(f.events.indexOf("/bundler:eez_getUserOperationFeeQuote")).toBeLessThan(f.events.indexOf("authorize:final"));
  expect(prepared.operation).toMatchObject({
    maxFeePerGas: 200n,
    maxPriorityFeePerGas: 50n,
    callData: quoted.callData as Hex,
    callGasLimit: BigInt(quoted.callGasLimit),
    verificationGasLimit: BigInt(quoted.verificationGasLimit),
    preVerificationGas: BigInt(quoted.preVerificationGas) + 64n * 40n,
  });
  expect(prepared.userOpHash).toBe(signed[0].userOpHash);
  expect(signed[0].operation.maxFeePerGas).toBe(200n);
  expect(signed[0].operation.maxPriorityFeePerGas).toBe(50n);
  const receipt = await f.service.send(prepared, async () => {});
  expect(receipt.userOpHash).toBe(signed[0].userOpHash);
  expect(f.sent[0].signature).toBe(prepared.operation.signature);
  expect(f.sent[0].signature).not.toBe(quoted.signature);
  expect(signed).toHaveLength(1);
});

test("composer fee rejection retains the signed operation and displays the correct retry actions", async () => {
  const f = fixture({ composerFeeQuotes: true });
  const { input, signed } = request(f, await record(f));
  const prepared = await f.service.prepare(input);
  const persist = (pending: PendingOperation) => { saved = pending; return Promise.resolve(); };
  let saved: PendingOperation | undefined;
  f.state.rejectComposerFee = true;
  const rejected = await f.service.send(prepared, persist).catch(errorText);
  expect(rejected).toBe("EEZ Composer declined the signed priority fee. Use Check / retry to keep the same fees, or Refresh proof for a new quote.");
  expect(saved).toBeDefined();
  f.state.rejectComposerFee = false;
  await f.service.send(restorePending(saved!, CHAIN.id, ENTRY_POINT), persist);
  expect(f.sent[1]).toEqual(f.sent[0]);
  expect(signed).toHaveLength(1);
});

test.each([false, true])("manual gas overrides are finalized before authorization (sponsor=%s)", async (sponsor) => {
  const f = fixture({ composerFeeQuotes: true });
  const { input, signed } = request(f, await record(f), { sponsor });

  const gasOverrides = {
    callGasLimit: 80_000n,
    verificationGasLimit: 3_500_000n,
    preVerificationGas: 45_000n,
    maxFeePerGas: 300n,
    maxPriorityFeePerGas: 60n,
  };
  const prepared = await f.service.prepare({ ...input, gasOverrides });
  expect(prepared.operation).toMatchObject(gasOverrides);
  expect(signed).toHaveLength(1);
  expect(signed[0].operation).toMatchObject(gasOverrides);
  await f.service.send(prepared, async () => {});
  expect(f.sent[0]).toMatchObject(Object.fromEntries(Object.entries(gasOverrides).map(([name, value]) => [name, toHex(value)])));
});

test("gas overrides below the transaction requirements fail before approval", async () => {
  const f = fixture({ composerFeeQuotes: true });
  const { input, signed } = request(f, await record(f));
  await expect(f.service.prepare({ ...input, gasOverrides: { verificationGasLimit: 1n } })).rejects.toThrow("Verification gas limit must be at least");
  await expect(f.service.prepare({ ...input, gasOverrides: { callGasLimit: 20_000n } })).rejects.toThrow("Call gas limit must be at least");
  await expect(f.service.prepare({ ...input, gasOverrides: { preVerificationGas: 30_000n } })).rejects.toThrow("Pre-verification gas must be at least");
  await expect(f.service.prepare({ ...input, gasOverrides: { maxFeePerGas: 150n } })).rejects.toThrow("below the current bundler quote");
  expect(signed).toHaveLength(0);
});

test("an unavailable composer quote fails before asking for approval", async () => {
  const f = fixture({ composerFeeQuotes: true });
  f.state.failComposerQuote = true;
  const { input, signed } = request(f, await record(f));
  await expect(f.service.prepare(input)).rejects.toThrow("Composer quote unavailable");
  expect(signed).toHaveLength(0);
  expect(f.sent).toHaveLength(0);
});

test("a lower Composer quote preserves the market fee caps and still signs once", async () => {
  const f = fixture({ composerFeeQuotes: true });
  f.state.composerFees = { maxFeePerGas: "0x50", maxPriorityFeePerGas: "0x1" };
  const { input, signed } = request(f, await record(f));
  const prepared = await f.service.prepare(input);
  const quoted = rpcCalls(f, "eez_getUserOperationFeeQuote")[0].params[0] as RpcOperation;
  expect(prepared.operation).toMatchObject({
    maxFeePerGas: 100n, maxPriorityFeePerGas: 2n, preVerificationGas: BigInt(quoted.preVerificationGas),
  });
  expect(signed).toHaveLength(1);
});

test.each(["legacyPaymaster", "invalidPaymasterGas"] as const)(
  "invalid %s sponsorship is rejected before proving",
  async (field) => {
    const f = fixture(),
      r = await record(f);
    f.state[field] = true;
    const { input, signed } = request(f, r, { sponsor: true });
    await expect(f.service.prepare(input)).rejects.toThrow(
      "Paymaster returned invalid",
    );
    expect(signed).toHaveLength(0);
  },
);

test.each([
  "proof",
  "isOwner",
  "rootsHash",
  "nullifier",
  "permission",
] as const)(
  "final authorization cannot change %s shape or public inputs",
  async (field) => {
    const f = fixture(),
      r = await record(f),
      { input } = request(f, r);
    const original = input.authorize;
    input.authorize = async (context) => {
      const signature = await original(context);
      if (context.stage === "final") {
        const invalid = {
          proof: "0x1234",
          isOwner: false,
          rootsHash: rootsHash + 1n,
          nullifier: "0x12",
          permission: "0x12",
        };
        return { ...signature, [field]: invalid[field] } as HonkSignature;
      }
      return signature;
    };
    await expect(f.service.prepare(input)).rejects.toThrow(
      "Authorization differs",
    );
    expect(f.sent).toHaveLength(0);
  },
);

test("persistence failure prevents submission, and changed signed fields are rejected before persistence", async () => {
  const f = fixture(),
    r = await record(f),
    prepared = await f.service.prepare(request(f, r).input);
  await expect(
    f.service.send(prepared, async () => {
      throw new Error("Storage full");
    }),
  ).rejects.toThrow("Storage full");
  expect(f.sent).toHaveLength(0);
  let persisted = false;
  await expect(
    f.service.send(
      { ...prepared, operation: { ...prepared.operation, callGasLimit: 1n } },
      async () => {
        persisted = true;
      },
    ),
  ).rejects.toThrow("Prepared operation was changed");
  expect(persisted).toBe(false);
  expect(f.sent).toHaveLength(0);
});

test("send retains checked signed bytes while asynchronous persistence is in flight", async () => {
  const f = fixture(),
    r = await record(f),
    prepared = await f.service.prepare(request(f, r).input);
  const original = prepared.operation;
  let saved: PendingOperation | undefined;
  await f.service.send(prepared, async (pending) => {
    saved = pending;
    prepared.operation = {
      ...prepared.operation,
      callData: "0xdead",
      signature: "0xdead",
    };
    await Promise.resolve();
  });
  expect(f.sent[0]).toEqual(saved!.operation);
  expect(restorePending(saved!, CHAIN.id, ENTRY_POINT).operation).toEqual(
    original,
  );
});

test("ambiguous submission retains pending bytes and reload retry performs no new signing, fees or estimation", async () => {
  const f = fixture(),
    r = await record(f),
    { input, signed } = request(f, r);
  const prepared = await f.service.prepare(input);
  f.state.failSend = true;
  let saved: PendingOperation | undefined;
  const persist = async (pending: PendingOperation) => {
    saved = JSON.parse(JSON.stringify(pending));
  };
  await expect(f.service.send(prepared, persist)).rejects.toThrow(
    "Submission outcome unknown",
  );
  expect(saved).toBeDefined();
  expect(f.sent).toHaveLength(1);
  const before = f.calls.length;
  f.state.failSend = false;
  const restored = restorePending(saved!, CHAIN.id, ENTRY_POINT);
  await f.service.send(restored, persist);
  expect(f.sent[1]).toEqual(f.sent[0]);
  expect(signed).toHaveLength(1);
  expect(f.calls.slice(before).map((call) => call.method)).toEqual([
    "eth_sendUserOperation",
    "eth_getUserOperationReceipt",
  ]);
});

test("terminal execution failure includes confirmed receipt/hash for archiving while transport errors retain pending state", async () => {
  const f = fixture(),
    r = await record(f),
    prepared = await f.service.prepare(request(f, r).input);
  f.state.receiptSuccess = false;
  let saved: PendingOperation | undefined;
  try {
    await f.service.send(prepared, async (pending) => {
      saved = pending;
    });
    throw new Error("Expected operation execution failure");
  } catch (error) {
    expect(error).toBeInstanceOf(UserOperationExecutionError);
    const failure = error as UserOperationExecutionError;
    expect(failure.userOpHash).toBe(prepared.userOpHash);
    expect(failure.receipt).toMatchObject({
      success: false,
      userOpHash: prepared.userOpHash,
      actualGasCost: 291n,
      receipt: { status: "success" },
    });
  }
  expect(saved!.userOpHash).toBe(prepared.userOpHash);
});

test("receipt lookup resolves known terminal failure without resubmitting its consumed nonce", async () => {
  const f = fixture(),
    r = await record(f),
    prepared = await f.service.prepare(request(f, r).input);
  f.state.failSend = true;
  let saved: PendingOperation | undefined;
  await expect(
    f.service.send(prepared, async (pending) => {
      saved = pending;
    }),
  ).rejects.toThrow("Submission outcome unknown");
  f.state.receiptSuccess = false;
  const before = f.calls.length;
  await expect(
    f.service.receipt(restorePending(saved!, CHAIN.id, ENTRY_POINT)),
  ).rejects.toBeInstanceOf(UserOperationExecutionError);
  expect(f.calls.slice(before).map((call) => call.method)).toEqual([
    "eth_getUserOperationReceipt",
  ]);
  expect(f.sent).toHaveLength(1);
});

test("receipt lookup preserves not-found errors for the UI to retry exact pending bytes", async () => {
  const f = fixture(),
    r = await record(f),
    prepared = await f.service.prepare(request(f, r).input);
  f.state.receiptMissing = true;
  await expect(f.service.receipt(prepared)).rejects.toMatchObject({
    name: "UserOperationReceiptNotFoundError",
  });
  expect(f.sent).toHaveLength(0);
});

test("receipt lookup checks saved signed fields before querying and validates returned receipt metadata", async () => {
  const f = fixture(),
    r = await record(f),
    prepared = await f.service.prepare(request(f, r).input);
  await expect(
    f.service.receipt({
      ...prepared,
      operation: { ...prepared.operation, nonce: 1n },
    }),
  ).rejects.toThrow("Prepared operation was changed");
  expect(rpcCalls(f, "eth_getUserOperationReceipt")).toHaveLength(0);
  await f.service.send(prepared, async () => {});
  f.state.receiptOverride.entryPoint = TARGET;
  await expect(f.service.receipt(prepared)).rejects.toThrow(
    "Bundler returned an inconsistent operation receipt",
  );
});

test.each([false, true])(
  "reprepare refreshes authorization while preserving deployed=%s sender, nonce, execution and factory intent",
  async (deployed) => {
    const f = fixture(),
      r = await record(f);
    f.state.deployed = deployed;
    const original = await f.service.prepare(request(f, r).input);
    const saved = serializePending(original, CHAIN.id, ENTRY_POINT),
      backup = JSON.stringify(saved);
    f.state.expectedRootsHash = rootsHash + 1n;
    f.state.maxFeePerGas = 120n;
    const { input, signed } = request(f, r, { rootsHash: rootsHash + 1n });
    const replacement = await f.service.reprepare(
      restorePending(saved, CHAIN.id, ENTRY_POINT),
      input,
    );
    expect(signed.map((context) => context.stage)).toEqual(["final"]);
    expect(replacement.operation).toMatchObject({
      sender: original.operation.sender,
      nonce: original.operation.nonce,
      callData: original.operation.callData,
      maxFeePerGas: 120n,
    });
    expect(replacement.operation.factory).toBe(original.operation.factory);
    expect(replacement.operation.factoryData).toBe(
      original.operation.factoryData,
    );
    expect(replacement.operation.signature).not.toBe(
      original.operation.signature,
    );
    expect(replacement.userOpHash).not.toBe(original.userOpHash);
    expect(
      decodeAbiParameters(
        honkSignatureParameters,
        replacement.operation.signature,
      )[0].rootsHash,
    ).toBe(rootsHash + 1n);
    expect(JSON.stringify(saved)).toBe(backup);
    expect(serializePending(original, CHAIN.id, ENTRY_POINT)).toEqual(saved);
    expect(f.sent).toHaveLength(0);
  },
);

test("reprepare can change only signature roots with the same UserOperation hash, keeping both original attempts intact", async () => {
  const f = fixture(),
    r = await record(f),
    original = await f.service.prepare(request(f, r).input);
  f.state.expectedRootsHash = rootsHash + 1n;
  const replacement = await f.service.reprepare(
    original,
    request(f, r, { rootsHash: rootsHash + 1n }).input,
  );
  expect(replacement.userOpHash).toBe(original.userOpHash);
  const savedOriginal = serializePending(original, CHAIN.id, ENTRY_POINT),
    savedReplacement = serializePending(replacement, CHAIN.id, ENTRY_POINT);
  expect(savedOriginal.signatureHash).not.toBe(savedReplacement.signatureHash);
  expect(
    restorePending(savedOriginal, CHAIN.id, ENTRY_POINT).operation,
  ).toEqual(original.operation);
  expect(
    restorePending(savedReplacement, CHAIN.id, ENTRY_POINT).operation,
  ).toEqual(replacement.operation);
});

test.each([
  "target",
  "value",
  "data",
  "aaAddress",
  "factory",
  "implementation",
  "sourceChainId",
  "accountAddress",
  "factoryNonce",
  "blinding",
  "keystoreAccount",
] as const)(
  "reprepare rejects changed %s before authorization",
  async (field) => {
    const f = fixture(),
      r = await record(f),
      original = await f.service.prepare(request(f, r).input);
    const replacementRecord = { ...r },
      { input, signed } = request(f, replacementRecord);
    if (field === "target") input.target = address(99);
    else if (field === "value") input.value++;
    else if (field === "data") input.data = "0x11223345";
    else if (["aaAddress", "factory", "implementation"].includes(field))
      Object.assign(replacementRecord, { [field]: address(99) });
    else
      Object.assign(replacementRecord, {
        [field]: (
          BigInt(replacementRecord[field as "sourceChainId"]) + 1n
        ).toString(),
      });
    await expect(f.service.reprepare(original, input)).rejects.toThrow();
    expect(signed).toHaveLength(0);
    expect(f.sent).toHaveLength(0);
  },
);

test("reprepare rejects an already advanced nonce before generating a proof", async () => {
  const f = fixture(),
    r = await record(f),
    original = await f.service.prepare(request(f, r).input);
  f.state.nonce++;
  const { input, signed } = request(f, r);
  try {
    await f.service.reprepare(original, input);
    throw new Error("Expected nonce mismatch");
  } catch (error) {
    expect(error).toBeInstanceOf(UserOperationNonceChangedError);
    expect(error).toMatchObject({
      sender: r.aaAddress,
      expectedNonce: 17n,
      actualNonce: 18n,
    });
  }
  expect(signed).toHaveLength(0);
  expect(f.sent).toHaveLength(0);
});

test("reprepare rejects nonce advancement during proving and never turns it into a new operation nonce", async () => {
  const f = fixture(),
    r = await record(f),
    original = await f.service.prepare(request(f, r).input);
  const { input, signed } = request(f, r),
    authorize = input.authorize;
  input.authorize = async (context) => {
    const proof = await authorize(context);
    if (context.stage === "final") f.state.nonce++;
    return proof;
  };
  await expect(f.service.reprepare(original, input)).rejects.toMatchObject({
    name: "UserOperationNonceChangedError",
    sender: r.aaAddress,
    expectedNonce: 17n,
    actualNonce: 18n,
  });
  expect(signed.map((context) => context.operation.nonce)).toEqual([17n]);
  expect(original.operation.nonce).toBe(17n);
  expect(f.sent).toHaveLength(0);
});

test("reprepare rejects changed deployment status before proof and rechecks deployment after proof", async () => {
  const f = fixture(),
    r = await record(f),
    original = await f.service.prepare(request(f, r).input);
  f.state.deployed = true;
  const first = request(f, r);
  await expect(f.service.reprepare(original, first.input)).rejects.toThrow(
    "Replacement operation changes pending intent",
  );
  expect(first.signed).toHaveLength(0);
  f.state.deployed = false;
  const { input, signed } = request(f, r),
    authorize = input.authorize;
  input.authorize = async (context) => {
    const proof = await authorize(context);
    if (context.stage === "final") f.state.deployed = true;
    return proof;
  };
  await expect(f.service.reprepare(original, input)).rejects.toThrow(
    "Account deployment changed while preparing replacement",
  );
  expect(signed).toHaveLength(1);
  expect(f.sent).toHaveLength(0);
});

test("reprepare snapshots requested execution and record fields across asynchronous authorization", async () => {
  const f = fixture(),
    r = await record(f),
    original = await f.service.prepare(request(f, r).input);
  const replacementRecord = { ...r },
    { input } = request(f, replacementRecord),
    authorize = input.authorize;
  input.authorize = async (context) => {
    const proof = await authorize(context);
    input.target = address(99);
    input.value = 99n;
    input.data = "0x99";
    replacementRecord.factoryNonce = "99";
    return proof;
  };
  const replacement = await f.service.reprepare(original, input);
  expect(replacement.operation.callData).toBe(original.operation.callData);
  expect(replacement.operation.factoryData).toBe(
    original.operation.factoryData,
  );
  expect(f.sent).toHaveLength(0);
});

test("unexpected bundler hash is rejected before receipt polling and retains the original pending hash", async () => {
  const f = fixture(),
    r = await record(f),
    prepared = await f.service.prepare(request(f, r).input);
  f.state.wrongSubmittedHash = true;
  let saved: PendingOperation | undefined;
  await expect(
    f.service.send(prepared, async (pending) => {
      saved = pending;
    }),
  ).rejects.toThrow("Bundler returned unexpected operation hash");
  expect(saved!.userOpHash).toBe(prepared.userOpHash);
  expect(rpcCalls(f, "eth_getUserOperationReceipt")).toHaveLength(0);
});

test.each(["userOpHash", "sender", "entryPoint", "nonce"] as const)(
  "inconsistent receipt %s cannot resolve a pending operation",
  async (field) => {
    const f = fixture(),
      r = await record(f),
      prepared = await f.service.prepare(request(f, r).input);
    f.state.receiptOverride[field] =
      field === "userOpHash"
        ? toHex(0n, { size: 32 })
        : field === "nonce"
          ? "0x0"
          : TARGET;
    await expect(f.service.send(prepared, async () => {})).rejects.toThrow(
      "Bundler returned an inconsistent operation receipt",
    );
  },
);

test.each([
  "unknown",
  "missing",
  "address",
  "bytes",
  "quantity",
  "overflow",
  "fees",
  "factory",
  "paymaster",
  "signature",
  "signatureBytes",
  "signatureHash",
] as const)(
  "pending restore rejects corrupt %s fields even when excluded from the UserOperation hash",
  async (corruption) => {
    const f = fixture(),
      r = await record(f),
      prepared = await f.service.prepare(request(f, r).input);
    const saved = serializePending(prepared, CHAIN.id, ENTRY_POINT);
    if (corruption === "unknown") saved.operation.sponsor = "untrusted";
    if (corruption === "missing") delete saved.operation.nonce;
    if (corruption === "address") saved.operation.sender = "0x1234";
    if (corruption === "bytes") saved.operation.callData = "0x123";
    if (corruption === "quantity") saved.operation.nonce = "17";
    if (corruption === "overflow")
      saved.operation.callGasLimit = toHex(1n << 128n);
    if (corruption === "fees")
      saved.operation.maxPriorityFeePerGas = toHex(101n);
    if (corruption === "factory") delete saved.operation.factory;
    if (corruption === "paymaster") saved.operation.paymaster = PAYMASTER;
    if (corruption === "signature") saved.operation.signature = "0xnothex";
    if (corruption === "signatureBytes") saved.operation.signature = "0xabcdef";
    if (corruption === "signatureHash")
      saved.signatureHash = toHex(0n, { size: 32 });
    expect(() => restorePending(saved, CHAIN.id, ENTRY_POINT)).toThrow();
    expect(() =>
      restorePending(
        serializePending(prepared, CHAIN.id, ENTRY_POINT),
        CHAIN.id,
        TARGET,
      ),
    ).toThrow("network mismatch");
  },
);
