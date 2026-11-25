import { expect, test } from "bun:test";
import { encodeErrorResult, type Hex } from "viem";
import { entryPoint08Abi } from "viem/account-abstraction";
import { loadConfig } from "../src/config.ts";
import { ComposerFeeRejection } from "../src/errors.ts";
import { revertData, simulationError, ViemGateway } from "../src/gateway.ts";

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
