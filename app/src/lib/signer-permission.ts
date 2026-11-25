import { decodeAbiParameters, encodeAbiParameters, isAddress, keccak256, zeroAddress, type Hex } from "viem";
import { permissionParameters } from "./abi";

export type PermissionFields = {
  account: string;
  startTime: string | bigint;
  endTime: string | bigint;
  callData: string;
};

export function signerPermissionHash(permission: Hex): bigint {
  return permission === "0x" ? 0n : BigInt(keccak256(permission).slice(0, 42));
}

export function decodeSignerPermission(permission: Hex) {
  return decodeAbiParameters(permissionParameters, permission)[0];
}

export function matchesPermissionCalldata(restriction: Hex, callData: Hex): boolean {
  if (restriction === "0x") return true;
  if (restriction.length < 10) return false;
  const candidate = restriction.length === 10 ? callData.slice(0, 10) : callData;
  return restriction.toLowerCase() === candidate.toLowerCase();
}

export function encodeSignerPermission(fields: PermissionFields, chainId = 0n): Hex {
  const account = fields.account.trim();
  if (!isAddress(account) || account === zeroAddress)
    throw new Error("Enter a valid stealth account address.");
  const startTime = unixSeconds(fields.startTime, "start time");
  const endTime = unixSeconds(fields.endTime, "end time");
  if (endTime !== 0n && endTime < startTime)
    throw new Error("End time must be on or after the start time.");
  const callData = fields.callData.trim() || "0x";
  if (callData !== "0x" && !/^0x(?:[\da-fA-F]{2}){4,}$/.test(callData))
    throw new Error("Enter 0x, a four-byte selector, or full hexadecimal calldata.");
  return encodeAbiParameters(permissionParameters, [{ account, chainId, startTime, endTime, callData: callData as Hex }]);
}

export function permissionTimeInputValue(value: string | bigint): string | undefined {
  if (typeof value === "string") return value;
  if (value === 0n) return "";
  const date = new Date(Number(value) * 1000);
  if (Number.isNaN(date.getTime())) return undefined;
  const localTime = formatLocalTime(date);
  return date.getSeconds() === 0 ? localTime.slice(0, -3) : localTime;
}

function unixSeconds(input: string | bigint, label: string): bigint {
  // Keep the exact stored second, including dates in a repeated daylight-saving hour.
  if (typeof input === "bigint") return input;
  if (input === "") return 0n;
  const parts = /^(\d{4,6}-\d{2}-\d{2}T\d{2}:\d{2})(:\d{2})?$/.exec(input);
  const iso = input.replace(/^\d{5,6}(?=-)/, year => `+${year.padStart(6, "0")}`);
  const date = new Date(iso);
  const milliseconds = date.getTime();
  if (!parts || Number.isNaN(milliseconds) || formatLocalTime(date) !== `${parts[1]}${parts[2] ?? ":00"}`)
    throw new Error(`Choose a valid ${label} in your local time zone.`);
  if (milliseconds <= 0) throw new Error(`Choose a ${label} after the Unix epoch.`);
  return BigInt(milliseconds / 1000);
}

function formatLocalTime(date: Date): string {
  const year = String(date.getFullYear()).padStart(4, "0");
  const [month, day, hour, minute, second] = [date.getMonth() + 1, date.getDate(), date.getHours(), date.getMinutes(), date.getSeconds()]
    .map(value => String(value).padStart(2, "0"));
  return `${year}-${month}-${day}T${hour}:${minute}:${second}`;
}
