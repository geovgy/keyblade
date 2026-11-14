import { test, expect } from "bun:test";
import {
  authorizeOperation,
  requireSuccessfulReceipt,
  type Operation,
} from "../src/lib/aa";
const address = "0x1111111111111111111111111111111111111111" as const;
test("finalizes before proof and preserves signed fields", async () => {
  const order: string[] = [];
  const operation: Operation = {
    sender: address,
    nonce: 0n,
    callData: "0x",
    callGasLimit: 1n,
    verificationGasLimit: 1n,
    preVerificationGas: 1n,
    maxFeePerGas: 1n,
    maxPriorityFeePerGas: 1n,
    signature: "0x",
  };
  const result = await authorizeOperation({
    operation,
    chainId: 1,
    entryPoint: address,
    finalize: async (op) => {
      order.push("gas");
      return { ...op, callGasLimit: 200n };
    },
    authorize: async ({ operation: op, typedData }) => {
      order.push("proof");
      expect(Object.isFrozen(op)).toBe(true);
      expect(op.callGasLimit).toBe(200n);
      expect(typedData.domain?.name).toBe("ERC4337");
      return {
        proof: "0x",
        isOwner: true,
        nullifier: `0x${"00".repeat(32)}`,
        rootsHash: 1n,
        permission: "0x",
      };
    },
  });
  expect(order).toEqual(["gas", "proof"]);
  expect(result.operation.callGasLimit).toBe(200n);
  expect(operation.callGasLimit).toBe(1n);
});
test("rejects failed operation receipt", () => {
  expect(() => requireSuccessfulReceipt({ success: false })).toThrow();
});
test("typed data hashes exactly to EntryPoint userOpHash", async () => {
  const { hashTypedData } = await import("viem");
  const operation: Operation = {
    sender: address,
    nonce: 9n,
    callData: "0x1234",
    callGasLimit: 200n,
    verificationGasLimit: 300n,
    preVerificationGas: 400n,
    maxFeePerGas: 5n,
    maxPriorityFeePerGas: 2n,
    signature: "0x",
  };
  await authorizeOperation({
    operation,
    chainId: 1,
    entryPoint: address,
    finalize: async (op) => op,
    authorize: async ({ typedData, userOpHash }) => {
      expect(hashTypedData(typedData)).toBe(userOpHash);
      return {
        proof: "0x",
        isOwner: true,
        nullifier: `0x${"00".repeat(32)}`,
        rootsHash: 1n,
        permission: "0x",
      };
    },
  });
});
test("pending JSON round trip preserves every signed field", async () => {
  const { serializePending, restorePending } = await import("../src/lib/aa");
  const operation: Operation = {
    sender: address,
    nonce: 2n,
    callData: "0x1234",
    callGasLimit: 20n,
    verificationGasLimit: 30n,
    preVerificationGas: 40n,
    maxFeePerGas: 5n,
    maxPriorityFeePerGas: 2n,
    signature: "0xabcdef",
  };
  const { getUserOperationHash } = await import("viem/account-abstraction");
  const userOpHash = getUserOperationHash({
    userOperation: operation,
    chainId: 1,
    entryPointAddress: address,
    entryPointVersion: "0.8",
  });
  const saved = JSON.parse(
    JSON.stringify(serializePending({ operation, userOpHash }, 1, address)),
  );
  expect(restorePending(saved, 1, address).operation).toEqual(operation);
  expect(() => restorePending(saved, 2, address)).toThrow();
});
