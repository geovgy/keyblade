import { expect, test } from "bun:test";
import { handleJsonRpc } from "../src/json-rpc";
import { RpcError } from "../src/errors";
const request = { jsonrpc: "2.0", method: "example", id: 0 };
test("preserves ids and supplies positional params", async () => {
  for (const id of [0, "", null, 1.5])
    expect(
      await handleJsonRpc({ ...request, id }, async (_, params) => params),
    ).toEqual({ jsonrpc: "2.0", id, result: [] });
});
test("rejects invalid envelopes and empty batches", async () => {
  for (const payload of [
    [],
    null,
    1,
    {},
    { ...request, id: false },
    { ...request, id: Infinity },
  ])
    expect(await handleJsonRpc(payload, async () => "unused")).toEqual({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    });
});
test("invalid positional parameters retain the request id and suppress notification errors", async () => {
  expect(
    await handleJsonRpc({ ...request, params: {} }, async () => "unused"),
  ).toMatchObject({
    id: 0,
    error: { code: -32602 },
  });
  expect(
    await handleJsonRpc(
      { jsonrpc: "2.0", method: "example", params: {} },
      async () => "unused",
    ),
  ).toBeUndefined();
});
test("executes notifications and omits their results and errors", async () => {
  let calls = 0;
  const dispatch = async () => {
    calls++;
    throw new Error("private");
  };
  expect(
    await handleJsonRpc([{ jsonrpc: "2.0", method: "example" }], dispatch),
  ).toBeUndefined();
  expect(calls).toBe(1);
});
test("batch mixes responses and notifications; exposes only RpcError details", async () => {
  const result = await handleJsonRpc(
    [request, { ...request, id: 1 }, { jsonrpc: "2.0", method: "notify" }],
    async (method) => {
      if (method === "notify") return true;
      throw new Error("secret token");
    },
  );
  expect(JSON.stringify(result)).not.toContain("secret");
  expect(result).toEqual(
    [0, 1].map((id) => ({
      jsonrpc: "2.0",
      id,
      error: { code: -32603, message: "Internal error" },
    })),
  );
  expect(
    await handleJsonRpc(request, async () => {
      throw new RpcError(-32602, "bad", { field: "nonce" });
    }),
  ).toEqual({
    jsonrpc: "2.0",
    id: 0,
    error: { code: -32602, message: "bad", data: { field: "nonce" } },
  });
});
