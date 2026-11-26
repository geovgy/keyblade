import { parseGwei } from "viem";
import type { UserOperation } from "viem/account-abstraction";

export const DEFAULT_VERIFICATION_GAS_FLOOR = 3_000_000n;

export const gasInputPatterns = {
  gas: /^\d*$/,
  gwei: /^\d*(?:\.\d{0,9})?$/,
};

export const userOperationGasFields = [
  { name: "callGasLimit", label: "Call gas limit", unit: "gas", bits: 128n },
  { name: "verificationGasLimit", label: "Verification gas limit", unit: "gas", bits: 128n },
  { name: "preVerificationGas", label: "Pre-verification gas", unit: "gas", bits: 256n },
  { name: "maxFeePerGas", label: "Max fee per gas", unit: "gwei", bits: 120n },
  { name: "maxPriorityFeePerGas", label: "Max priority fee per gas", unit: "gwei", bits: 120n },
] as const;

type UserOperationGas = Pick<UserOperation<"0.8">, (typeof userOperationGasFields)[number]["name"]>;
export type GasOverrides = Partial<UserOperationGas>;
export type GasInputs = Partial<Record<keyof UserOperationGas, string>>;

export function validateGasOverrides(overrides: GasOverrides, verificationGasFloor: bigint) {
  for (const { name, label, bits } of userOperationGasFields) {
    const value = overrides[name];
    if (value === undefined) continue;
    if (typeof value !== "bigint" || value < (name === "maxPriorityFeePerGas" ? 0n : 1n) || value >= 1n << bits)
      throw new Error(`${label} is out of range.`);
  }
  if (overrides.verificationGasLimit !== undefined && overrides.verificationGasLimit < verificationGasFloor)
    throw new Error(`Verification gas limit must be at least ${verificationGasFloor.toLocaleString("en-US")}.`);
  if (overrides.maxFeePerGas !== undefined && overrides.maxPriorityFeePerGas !== undefined && overrides.maxPriorityFeePerGas > overrides.maxFeePerGas)
    throw new Error("Max priority fee per gas cannot be higher than max fee per gas.");
}

export function parseGasOverrides(inputs: GasInputs, verificationGasFloor: bigint): GasOverrides {
  const overrides: GasOverrides = {};
  for (const { name, label, unit } of userOperationGasFields) {
    const value = inputs[name]?.trim();
    if (!value) continue;
    if (unit === "gwei") {
      if (value === "." || !gasInputPatterns.gwei.test(value))
        throw new Error(`${label} must be a decimal amount in gwei with up to 9 decimal places.`);
      overrides[name] = parseGwei(value);
    } else {
      if (!gasInputPatterns.gas.test(value)) throw new Error(`${label} must be a whole number.`);
      overrides[name] = BigInt(value);
    }
  }
  validateGasOverrides(overrides, verificationGasFloor);
  return overrides;
}
