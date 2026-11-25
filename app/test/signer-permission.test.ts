import { expect, test } from "bun:test";
import { decodeAbiParameters, keccak256, maxUint256 } from "viem";
import { permissionParameters } from "../src/lib/abi";
import { decodeSignerPermission, encodeSignerPermission, permissionTimeInputValue, signerPermissionHash } from "../src/lib/signer-permission";

const account = "0x1111111111111111111111111111111111111111";
const fields = { account, startTime: "", endTime: "", callData: "" };

test("permission fields encode as the AccountV08 tuple with chain ID zero", () => {
  const startTime = BigInt(new Date(2027, 0, 15, 9, 30, 42).getTime() / 1000);
  for (const callData of ["", "0x12345678", "0x12345678abcd"]) {
    const encoded = encodeSignerPermission({ ...fields, startTime: "2027-01-15T09:30:42", callData });
    expect(decodeAbiParameters(permissionParameters, encoded)).toEqual([
      { account, chainId: 0n, startTime, endTime: 0n, callData: callData || "0x" },
    ]);
    expect(signerPermissionHash(encoded)).toBe(BigInt(keccak256(encoded).slice(0, 42)));
  }
  expect(signerPermissionHash("0x")).toBe(0n);
});

test("permission fields reject zero accounts, reversed times, and invalid calldata", () => {
  expect(() => encodeSignerPermission({ ...fields, account: `0x${"0".repeat(40)}` })).toThrow("stealth account address");
  expect(() => encodeSignerPermission({ ...fields, startTime: "2027-01-15T09:30:02", endTime: "2027-01-15T09:30:01" })).toThrow("on or after");
  expect(() => encodeSignerPermission({ ...fields, startTime: "2027-02-30T09:30" })).toThrow("valid start time");
  expect(() => encodeSignerPermission({ ...fields, callData: "0x1234" })).toThrow("four-byte selector");
  expect(() => encodeSignerPermission({ ...fields, callData: "0x12345678a" })).toThrow("four-byte selector");
});

test("local permission times handle daylight saving and preserve exact saved seconds", () => {
  const previousZone = process.env.TZ;
  process.env.TZ = "America/New_York";
  try {
    expect(() => encodeSignerPermission({ ...fields, startTime: "2027-03-14T02:30" })).toThrow("local time zone");
    const laterOccurrence = 1825569017n; // 2027-11-07 at 06:30:17 UTC, after the local clocks fall back.
    expect(permissionTimeInputValue(laterOccurrence)).toBe("2027-11-07T01:30:17");
    expect(permissionTimeInputValue(laterOccurrence - 17n)).toBe("2027-11-07T01:30");
    expect(decodeSignerPermission(encodeSignerPermission({ ...fields, startTime: laterOccurrence })).startTime).toBe(laterOccurrence);
    const start = decodeSignerPermission(encodeSignerPermission({ ...fields, startTime: "2027-11-07T01:30:17" })).startTime;
    expect(start).toBe(laterOccurrence - 3600n);
    expect(permissionTimeInputValue(0n)).toBe("");
    expect(permissionTimeInputValue(maxUint256)).toBeUndefined();
    expect(decodeSignerPermission(encodeSignerPermission({ ...fields, endTime: maxUint256 })).endTime).toBe(maxUint256);
  } finally {
    if (previousZone === undefined) delete process.env.TZ;
    else process.env.TZ = previousZone;
  }
});
