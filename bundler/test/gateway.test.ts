import { expect, test } from "bun:test";
import { decodeFunctionData, encodeAbiParameters, encodeErrorResult, encodeFunctionData, keccak256, parseAbi, toHex, zeroHash, type Address, type Hex } from "viem";
import { entryPoint08Abi, getUserOperationHash } from "viem/account-abstraction";
import { accountAbi, accountFactoryAbi, honkSignatureParameters } from "../../app/src/lib/abi.ts";
import { loadConfig } from "../src/config.ts";
import { ComposerFeeRejection } from "../src/errors.ts";
import { revertData, simulationError, ViemGateway } from "../src/gateway.ts";
import type { UserOperation } from "../src/user-operation.ts";

test("empty revert data is an execution failure, so gas search can distinguish it from an unavailable composer", () => {
  const error = { cause: { data: "0x", code: 3 } };
  expect(revertData(error)).toBe("0x");
  expect(simulationError(error)).toMatchObject({
    code: -32500,
    data: { revertData: "0x" },
  });
  expect(simulationError(new Error("transport disconnected"))).toMatchObject({
    code: -32000,
  });
});

test("preserves EntryPoint AA reason and maps signature/window failures to bundler errors", () => {
  for (const [reason, code] of [
    ["AA24 signature error", -32507],
    ["AA22 expired or not due", -32503],
    ["AA21 didn't pay prefund", -32500],
  ] as const) {
    const data = encodeErrorResult({
      abi: entryPoint08Abi,
      errorName: "FailedOp",
      args: [0n, reason],
    });
    expect(simulationError({ cause: { data } })).toMatchObject({
      code,
      message: reason,
    });
  }
});

test("only the composer's structured L1 tariff rejection is treated as definitive", async () => {
  let code = "l1_tip_underfunded";
  const rpc = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const body = await request.json();
      return Response.json({
        jsonrpc: "2.0", id: body.id,
        error: { code: -32003, message: "settlement tariff admission failed", data: { code } },
      });
    },
  });
  try {
    const gateway = new ViemGateway(loadConfig({
      PRIVATE_KEY: `0x${"11".repeat(32)}`,
      L1_RPC_URL: rpc.url.href,
      EEZ_COMPOSER_RPC_URL: rpc.url.href,
      SIMULATION_ADDRESS: `0x${"22".repeat(20)}`,
    }));
    const raw = "0x0102" as Hex;
    await expect(gateway.submit(raw)).rejects.toBeInstanceOf(ComposerFeeRejection);
    code = "quote_unavailable";
    await expect(gateway.submit(raw)).rejects.not.toBeInstanceOf(ComposerFeeRejection);
  } finally {
    rpc.stop(true);
  }
});

test.each([false, true])("unsigned Composer quote prices AccountV08 authorization with factory deployment=%s", async (deploy) => {
  const sender: Address = "0x1111111111111111111111111111111111111111";
  const implementation: Address = "0x2222222222222222222222222222222222222222";
  const verifier: Address = "0x3333333333333333333333333333333333333333";
  const owner = toHex(9n, { size: 32 });
  const proof = `0x${"01".repeat(10_304)}` as Hex;
  const permission = "0x1234" as Hex;
  const op: UserOperation = {
    sender, nonce: 17n, callData: "0x12345678", callGasLimit: 75_000n,
    verificationGasLimit: 500_000n, preVerificationGas: 450_000n,
    maxFeePerGas: 100n, maxPriorityFeePerGas: 2n,
    signature: encodeAbiParameters(honkSignatureParameters, [{
      proof, permission, isOwner: false, nullifier: zeroHash, rootsHash: 31n,
    }]),
    ...(deploy ? {
      factory: "0x4444444444444444444444444444444444444444",
      factoryData: encodeFunctionData({ abi: accountFactoryAbi, functionName: "createAccount", args: [implementation, owner, 696991n, 0n] }),
    } : {}),
  };
  const verifierLookup = parseAbi(["function verifier() view returns (address)"]);
  const authorization = parseAbi([
    "function verifyAuth((uint256 rootsHash,bytes32 account,bytes32 nullifier,bool isOwner,bytes20 permissionHash,bytes32 messageHash) auth,bytes proof) view returns (bool)",
  ]);
  const reads: Address[] = [];
  const rpc = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      const body = await request.json();
      let result;
      switch (body.method) {
        case "eth_call": {
          const { to, data } = body.params[0];
          reads.push(to);
          const { functionName } = decodeFunctionData({ abi: [...accountAbi, ...verifierLookup], data });
          if (functionName === "verifier") {
            expect(to).toBe(deploy ? implementation : sender);
            result = encodeAbiParameters([{ type: "address" }], [verifier]);
          } else {
            expect(functionName).toBe("owner");
            expect(to).toBe(sender);
            result = owner;
          }
          break;
        }
        case "eth_getBalance":
          result = toHex(10n ** 18n);
          break;
        case "eez_quoteFee": {
          const [tx, options] = body.params;
          expect(options).toEqual({ transactionTypes: ["0x2"] });
          expect(tx.to).toBe(verifier);
          const { args } = decodeFunctionData({ abi: authorization, data: tx.data });
          expect(args).toEqual([{
            account: owner, isOwner: false, nullifier: zeroHash, rootsHash: 31n,
            permissionHash: keccak256(permission).slice(0, 42) as Hex,
            messageHash: getUserOperationHash({ userOperation: op, entryPointAddress: config.entryPoint, entryPointVersion: "0.8", chainId: config.chainId }),
          }, proof]);
          const nonce = "0x0", gas = toHex(500_000n);
          const normalized = { ...tx, from: tx.from.toLowerCase(), nonce, gas };
          const requestHash = keccak256(toHex(JSON.stringify(Object.fromEntries(Object.entries(normalized).sort(([a], [b]) => a.localeCompare(b))))));
          result = {
            version: 1, chainId: tx.chainId, nonce, expiresAt: toHex(Math.floor(Date.now() / 1000) + 20),
            options: [{ type: "0x2", gas, requestHash, estimatedFee: "0x0", maxFeePerGas: "0xc8", maxPriorityFeePerGas: "0x32" }],
          };
          break;
        }
        default: throw new Error(`Unexpected RPC method ${body.method}`);
      }
      return Response.json({ jsonrpc: "2.0", id: body.id, result });
    },
  });
  const config = loadConfig({
    PRIVATE_KEY: `0x${"11".repeat(32)}`, L1_RPC_URL: rpc.url.href,
    EEZ_COMPOSER_RPC_URL: rpc.url.href, SIMULATION_ADDRESS: verifier,
  });
  try {
    await expect(new ViemGateway(config).quoteAuthorization(op)).resolves.toEqual({ maxFeePerGas: 200n, maxPriorityFeePerGas: 50n });
    expect(reads).toHaveLength(deploy ? 1 : 2);
  } finally {
    rpc.stop(true);
  }
});
