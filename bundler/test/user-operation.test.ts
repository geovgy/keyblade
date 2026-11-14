import { describe, expect, test } from "bun:test";
import {
  parseUserOperation,
  toPackedUserOperation,
  toRpcUserOperation,
} from "../src/user-operation";
const base = {
  sender: `0x${"11".repeat(20)}`,
  nonce: "0x0",
  callData: "0x",
  signature: "0x",
  callGasLimit: "0x1",
  verificationGasLimit: "0x2",
  preVerificationGas: "0x3",
  maxFeePerGas: "0x5",
  maxPriorityFeePerGas: "0x4",
};
describe("user operations", () => {
  test("packs high and low halves in EntryPoint order", () => {
    const op = parseUserOperation(base);
    expect(toPackedUserOperation(op).accountGasLimits).toBe(
      `0x${"0".repeat(31)}2${"0".repeat(31)}1`,
    );
    expect(toPackedUserOperation(op).gasFees).toBe(
      `0x${"0".repeat(31)}4${"0".repeat(31)}5`,
    );
    expect(toRpcUserOperation(op)).toEqual(base);
  });
  test("estimation defaults and required send fields", () => {
    const minimal = { sender: base.sender, nonce: "0x0", callData: "0x" };
    expect(parseUserOperation(minimal, { estimation: true }).signature).toBe(
      "0x",
    );
    expect(() => parseUserOperation(minimal)).toThrow();
  });
  test("rejects malformed quantities and packing overflow", () => {
    for (const nonce of ["0x00", "1", 1, "0x", "-0x1", `0x1${"0".repeat(64)}`])
      expect(() => parseUserOperation({ ...base, nonce })).toThrow();
    expect(() =>
      parseUserOperation({ ...base, callGasLimit: `0x1${"0".repeat(32)}` }),
    ).toThrow();
    expect(
      parseUserOperation({ ...base, nonce: `0x${"f".repeat(64)}` }).nonce,
    ).toBe((1n << 256n) - 1n);
  });
  test("validates grouped fields, bytes, addresses and fees", () => {
    for (const patch of [
      { factory: base.sender },
      { factoryData: "0x" },
      { paymaster: base.sender },
      { callData: "0x1" },
      { sender: `0x${"0".repeat(40)}` },
      { maxPriorityFeePerGas: "0x6" },
      { eip7702Auth: {} },
      { extra: true },
    ])
      expect(() => parseUserOperation({ ...base, ...patch })).toThrow();
    const op = parseUserOperation(
      { ...base, paymaster: base.sender, paymasterData: "0xab" },
      { estimation: true },
    );
    expect(op.paymasterPostOpGasLimit).toBe(0n);
    expect(toPackedUserOperation(op).paymasterAndData).toBe(
      `0x${"11".repeat(20)}${"0".repeat(64)}ab`,
    );
  });
});
