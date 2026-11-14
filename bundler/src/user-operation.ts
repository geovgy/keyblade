import { concat, toHex, type Address, type Hex } from "viem";
import { invalidParams } from "./errors";
export type UserOperation = {
  sender: Address;
  nonce: bigint;
  factory?: Address;
  factoryData?: Hex;
  callData: Hex;
  callGasLimit: bigint;
  verificationGasLimit: bigint;
  preVerificationGas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  paymaster?: Address;
  paymasterVerificationGasLimit?: bigint;
  paymasterPostOpGasLimit?: bigint;
  paymasterData?: Hex;
  signature: Hex;
};
const gas = [
  "callGasLimit",
  "verificationGasLimit",
  "preVerificationGas",
  "maxFeePerGas",
  "maxPriorityFeePerGas",
] as const;
const keys = new Set([
  "sender",
  "nonce",
  "factory",
  "factoryData",
  "callData",
  ...gas,
  "paymaster",
  "paymasterVerificationGasLimit",
  "paymasterPostOpGasLimit",
  "paymasterData",
  "signature",
]);
export function parseUserOperation(
  value: unknown,
  options: { estimation?: boolean } = {},
): UserOperation {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw invalidParams("User operation must be an object");
  const v = value as Record<string, unknown>;
  for (const k of Object.keys(v))
    if (!keys.has(k))
      throw invalidParams(
        k === "eip7702Auth"
          ? "eip7702Auth is unsupported"
          : `Unknown field: ${k}`,
      );
  const address = (k: string): Address => {
    const x = v[k];
    if (
      typeof x !== "string" ||
      !/^0x[0-9a-fA-F]{40}$/.test(x) ||
      /^0x0{40}$/.test(x)
    )
      throw invalidParams(`Invalid address: ${k}`);
    return x.toLowerCase() as Address;
  };
  const bytes = (k: string, optional = false): Hex => {
    const x = v[k];
    if (x === undefined && optional) return "0x";
    if (typeof x !== "string" || !/^0x(?:[0-9a-fA-F]{2})*$/.test(x))
      throw invalidParams(`Invalid bytes: ${k}`);
    return x as Hex;
  };
  const quantity = (k: string, bits: number, optional = false): bigint => {
    const x = v[k];
    if (x === undefined && optional) return 0n;
    if (typeof x !== "string" || !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(x))
      throw invalidParams(`Invalid quantity: ${k}`);
    const n = BigInt(x);
    if (n >= 1n << BigInt(bits))
      throw invalidParams(`Quantity exceeds uint${bits}: ${k}`);
    return n;
  };
  const op: UserOperation = {
    sender: address("sender"),
    nonce: quantity("nonce", 256),
    callData: bytes("callData"),
    signature: bytes("signature", options.estimation),
    callGasLimit: 0n,
    verificationGasLimit: 0n,
    preVerificationGas: 0n,
    maxFeePerGas: 0n,
    maxPriorityFeePerGas: 0n,
  };
  for (const k of gas)
    op[k] = quantity(
      k,
      k === "preVerificationGas" ? 256 : 128,
      options.estimation,
    );
  if (
    v.maxFeePerGas !== undefined &&
    v.maxPriorityFeePerGas !== undefined &&
    op.maxPriorityFeePerGas > op.maxFeePerGas
  )
    throw invalidParams("Priority fee exceeds maximum fee");
  if (v.factory !== undefined || v.factoryData !== undefined) {
    op.factory = address("factory");
    op.factoryData = bytes("factoryData");
  }
  if (
    [
      "paymaster",
      "paymasterData",
      "paymasterVerificationGasLimit",
      "paymasterPostOpGasLimit",
    ].some((k) => v[k] !== undefined)
  ) {
    op.paymaster = address("paymaster");
    op.paymasterData = bytes("paymasterData");
    op.paymasterVerificationGasLimit = quantity(
      "paymasterVerificationGasLimit",
      128,
      options.estimation,
    );
    op.paymasterPostOpGasLimit = quantity(
      "paymasterPostOpGasLimit",
      128,
      options.estimation,
    );
  }
  return op;
}
export function toPackedUserOperation(op: UserOperation) {
  return {
    sender: op.sender,
    nonce: op.nonce,
    initCode: op.factory
      ? concat([op.factory, op.factoryData!])
      : ("0x" as Hex),
    callData: op.callData,
    accountGasLimits: concat([
      toHex(op.verificationGasLimit, { size: 16 }),
      toHex(op.callGasLimit, { size: 16 }),
    ]),
    preVerificationGas: op.preVerificationGas,
    gasFees: concat([
      toHex(op.maxPriorityFeePerGas, { size: 16 }),
      toHex(op.maxFeePerGas, { size: 16 }),
    ]),
    paymasterAndData: op.paymaster
      ? concat([
          op.paymaster,
          toHex(op.paymasterVerificationGasLimit!, { size: 16 }),
          toHex(op.paymasterPostOpGasLimit!, { size: 16 }),
          op.paymasterData!,
        ])
      : ("0x" as Hex),
    signature: op.signature,
  };
}
export function toRpcUserOperation(op: UserOperation): Record<string, string> {
  return Object.fromEntries(
    Object.entries(op)
      .filter(([, v]) => v !== undefined)
      .map(([k, v]) => [k, typeof v === "bigint" ? toHex(v) : v]),
  );
}
