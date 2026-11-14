import { expect, test } from "bun:test";
import { entryPoint08Address } from "viem/account-abstraction";
import { loadConfig } from "../src/config";
const valid = {
  PRIVATE_KEY: `0x${"12".repeat(32)}`,
  L1_RPC_URL: "https://rpc.example",
  EEZ_COMPOSER_RPC_URL: "http://composer.example",
  SIMULATION_ADDRESS: `0x${"11".repeat(20)}`,
} as const;
test("requires deployment credentials and endpoints", () => {
  for (const key of Object.keys(valid))
    expect(() => loadConfig({ ...valid, [key]: undefined })).toThrow(key);
});
test("defaults to EntryPoint v0.8 and accepts explicit deployment addresses", () => {
  expect(loadConfig(valid).entryPoint).toBe(entryPoint08Address);
  expect(
    loadConfig({ ...valid, ENTRY_POINT: valid.SIMULATION_ADDRESS }).entryPoint,
  ).toBe(valid.SIMULATION_ADDRESS);
  for (const key of ["ENTRY_POINT", "SIMULATION_ADDRESS"])
    for (const value of ["invalid", `0x${"0".repeat(40)}`])
      expect(() => loadConfig({ ...valid, [key]: value })).toThrow(key);
});
test("rejects malformed private keys and non HTTP endpoints", () => {
  for (const value of ["1234", "0x12", `0x${"gg".repeat(32)}`])
    expect(() => loadConfig({ ...valid, PRIVATE_KEY: value })).toThrow();
  for (const key of ["L1_RPC_URL", "EEZ_COMPOSER_RPC_URL"])
    for (const value of ["not a URL", "ws://rpc.example", "file:///tmp/rpc"])
      expect(() => loadConfig({ ...valid, [key]: value })).toThrow();
});
test("gas settings become bigint and reject invalid operational bounds", () => {
  const config = loadConfig({
    ...valid,
    MAX_CALL_GAS: "123",
    MAX_VERIFICATION_GAS: "456",
    MAX_BUNDLE_GAS: "789",
    GAS_SEARCH_PRECISION: "10",
  });
  expect([
    config.maxCallGas,
    config.maxVerificationGas,
    config.maxBundleGas,
    config.gasSearchPrecision,
  ]).toEqual([123n, 456n, 789n, 10n]);
  for (const key of [
    "MAX_CALL_GAS",
    "MAX_VERIFICATION_GAS",
    "MAX_BUNDLE_GAS",
    "GAS_SEARCH_PRECISION",
  ])
    for (const value of ["0", "-1", "1.5", "NaN", "9007199254740992"])
      expect(() => loadConfig({ ...valid, [key]: value })).toThrow(key);
  expect(() => loadConfig({ ...valid, PORT: "65536" })).toThrow("PORT");
  expect(() =>
    loadConfig({ ...valid, MAX_PENDING: "33", MAX_RECORDS: "32" }),
  ).toThrow("MAX_PENDING");
});
