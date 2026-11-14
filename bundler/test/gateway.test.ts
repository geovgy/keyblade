import { expect, test } from "bun:test";
import { encodeErrorResult } from "viem";
import { entryPoint08Abi } from "viem/account-abstraction";
import { revertData, simulationError } from "../src/gateway.ts";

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
