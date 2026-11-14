import { expect, test } from "bun:test";
import { createHandler } from "../src/server";
const call = { jsonrpc: "2.0", method: "echo", params: ["hello"], id: 0 };
const request = (body: string, headers?: HeadersInit) =>
  new Request("http://localhost/", { method: "POST", body, headers });
test("HTTP parse errors and invalid requests carry null ids", async () => {
  const handler = createHandler({ maxRequestBytes: 4096 }, async () => true);
  for (const [body, code] of [
    ["{", -32700],
    ["null", -32600],
    ["[]", -32600],
  ] as const) {
    const response = await handler(request(body));
    expect(response.headers.get("content-type")).toBe("application/json");
    expect(await response.json()).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: { code },
    });
  }
});
test("HTTP preserves ids and executes notifications with empty 204 responses", async () => {
  const calls: string[] = [];
  const handler = createHandler(
    { maxRequestBytes: 4096 },
    async (method, params) => {
      calls.push(method);
      return params;
    },
  );
  for (const id of [0, "client", null]) {
    const response = await handler(request(JSON.stringify({ ...call, id })));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      jsonrpc: "2.0",
      id,
      result: ["hello"],
    });
  }
  const response = await handler(
    request(JSON.stringify({ jsonrpc: "2.0", method: "notify" })),
  );
  expect(response.status).toBe(204);
  expect(await response.text()).toBe("");
  expect(calls).toEqual(["echo", "echo", "echo", "notify"]);
});
test("bearer authentication rejects missing and incorrect credentials before dispatch", async () => {
  let calls = 0;
  const handler = createHandler(
    { apiKey: "test-key", maxRequestBytes: 4096 },
    async () => ++calls,
  );
  for (const authorization of ["", "Bearer wrong", "Basic test-key"])
    expect(
      (await handler(request(JSON.stringify(call), { authorization }))).status,
    ).toBe(401);
  expect(calls).toBe(0);
  expect(
    (
      await handler(
        request(JSON.stringify(call), { authorization: "Bearer test-key" }),
      )
    ).status,
  ).toBe(200);
  expect(calls).toBe(1);
});
test("body cap applies to declared length and streamed bytes without dispatch", async () => {
  let calls = 0;
  const handler = createHandler({ maxRequestBytes: 16 }, async () => ++calls);
  expect(
    (await handler(request("{}", { "content-length": "17" }))).status,
  ).toBe(413);
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      controller.enqueue(new TextEncoder().encode("123456789"));
    },
    cancel() {
      cancelled = true;
    },
  });
  const response = await handler(
    new Request("http://localhost/", { method: "POST", body }),
  );
  expect(response.status).toBe(413);
  expect(await response.json()).toMatchObject({
    id: null,
    error: { code: -32600 },
  });
  expect(cancelled).toBe(true);
  expect(calls).toBe(0);
});
test("batch cap accepts 32 requests and rejects 33 before dispatch", async () => {
  let calls = 0;
  const handler = createHandler(
    { maxRequestBytes: 10000 },
    async () => ++calls,
  );
  const accepted = await handler(
    request(
      JSON.stringify(Array.from({ length: 32 }, (_, id) => ({ ...call, id }))),
    ),
  );
  expect(((await accepted.json()) as unknown[]).length).toBe(32);
  expect(calls).toBe(32);
  const rejected = await handler(request(JSON.stringify(Array(33).fill(call))));
  expect(await rejected.json()).toMatchObject({
    id: null,
    error: { code: -32600 },
  });
  expect(calls).toBe(32);
});
