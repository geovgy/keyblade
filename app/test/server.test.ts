import { afterAll, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encodeFunctionData, parseTransaction, recoverTransactionAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { registryAbi } from "../src/lib/registry";

const root = await mkdtemp(join(tmpdir(), "keystore-server-"));
await Bun.write(
  join(root, "index.html"),
  "<!doctype html><title>Keystore test</title>",
);
await Bun.write(join(root, ".env"), "SECRET=must-not-be-served");
const calls: string[] = [];
const transactions: Hex[] = [];
const registry = "0x1111111111111111111111111111111111111111";
const relayKey = `0x${"33".repeat(32)}` as Hex;
const relayer = privateKeyToAccount(relayKey).address;
const txHash = `0x${"ab".repeat(32)}`;
let rpcChainId = "0x7a69";
let rejectProof = false;
let gasEstimate = 1_048_576n;
const backend = Bun.serve({
  port: 0,
  async fetch(request) {
    const body = await request.json();
    calls.push(body.method);
    if (body.method === "eth_sendRawTransaction") transactions.push(body.params[0]);
    if (rejectProof && body.method === "eth_estimateGas")
      return Response.json({ jsonrpc: "2.0", id: body.id, error: { code: -32000, message: "Invalid proof" } });
    const result =
      body.method === "eth_chainId"
        ? rpcChainId
        : body.method === "eth_sendRawTransaction"
          ? txHash
        : body.method === "eth_getTransactionCount"
          ? `0x${transactions.length.toString(16)}`
        : body.method === "eth_getBlockByNumber"
          ? { number: "0x1", baseFeePerGas: "0x1", transactions: [], timestamp: "0x1" }
        : body.method === "eth_estimateGas"
          ? `0x${gasEstimate.toString(16)}`
        : body.method === "eth_getBalance"
          ? "0x0"
          : "0x1";
    return Response.json({ jsonrpc: "2.0", id: body.id, result });
  },
});
const saved = { ...process.env };
Object.assign(process.env, {
  APP_PORT: "0",
  APP_DIST: root,
  LOCAL_DEMO: "true",
  REGISTRY_ADDRESS: registry,
  REGISTRY_CHAIN_ID: "31337",
  REGISTRY_RELAYER_PRIVATE_KEY: relayKey,
  EXECUTION_RPC_URL: backend.url.toString(),
  ROLLUPX_RPC_URL: backend.url.toString(),
});
const { server } = await import("../server");
process.env = saved;
afterAll(async () => {
  await server.stop(true);
  await backend.stop(true);
  await rm(root, { recursive: true });
});
const post = (path: string, body: unknown) =>
  fetch(new URL(path, server.url), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

test("RPC gateway permits wallet reads and rejects admin methods including inside batches", async () => {
  const result = await (
    await post("/rpc/execution", [
      { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] },
      { jsonrpc: "2.0", id: 2, method: "anvil_setBalance", params: [] },
      { jsonrpc: "2.0", id: 3, method: "eth_sendTransaction", params: [] },
    ])
  ).json();
  expect(result[0].result).toBe("0x7a69");
  expect(result[1].error.code).toBe(-32601);
  expect(result[2].error.code).toBe(-32601);
  expect(calls).not.toContain("anvil_setBalance");
  expect(calls).not.toContain("eth_sendTransaction");
});

test("static server returns SPA routes but never dotfiles or HTML for missing assets", async () => {
  expect(
    await (await fetch(new URL("/accounts", server.url))).text(),
  ).toContain("Keystore test");
  for (const path of [
    "/.env",
    "/%2eenv",
    "/assets/missing.js",
    "/circuits/missing.json",
  ]) {
    expect((await fetch(new URL(path, server.url))).status).toBe(404);
  }
});

test("local fee quotes are available without sponsorship and malformed faucet requests fail", async () => {
  const quote = await (
    await post("/rpc/fees", {
      jsonrpc: "2.0",
      id: 4,
      method: "pimlico_getUserOperationGasPrice",
      params: [],
    })
  ).json();
  expect(quote.result.fast.maxFeePerGas).toBe("0x3");
  expect((await post("/api/faucet", { address: "invalid" })).status).toBe(400);
});

test("nonlocal fee quotes use the execution RPC when no paymaster provider is configured", async () => {
  const previous = process.env;
  let unsponsored: typeof server | undefined;
  try {
    process.env = {
      ...saved,
      APP_PORT: "0",
      APP_DIST: root,
      LOCAL_DEMO: "false",
      EXECUTION_RPC_URL: backend.url.toString(),
      PIMLICO_URL: "",
    };
    unsponsored = (await import("../server.ts?unsponsored")).server;
    const response = await fetch(new URL("/rpc/fees", unsponsored.url), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify([
        { jsonrpc: "2.0", id: 1, method: "pimlico_getUserOperationGasPrice", params: [] },
        { jsonrpc: "2.0", id: 2, method: "pm_getPaymasterData", params: [] },
      ]),
    });
    const [quote, sponsorship] = await response.json();
    expect(quote.result.fast).toEqual({ maxFeePerGas: "0x3", maxPriorityFeePerGas: "0x1" });
    expect(sponsorship.error.code).toBe(-32601);
  } finally {
    process.env = previous;
    await unsponsored?.stop(true);
  }
});

const registryData = encodeFunctionData({
  abi: registryAbi,
  functionName: "setAccount",
  args: [{
    authTreeEpoch: 0n, previousTreeEpoch: 0n, authRootsHash: 1n,
    previousRootsHash: 2n, nonceRootsHash: 3n, registryLeaf: 4n,
    nonceNullifier: 5n, updateNullifier: 6n,
  }, "0x1234"],
});

test("registry relay submits only setAccount to its configured registry using its own gas payer", async () => {
  const response = await post("/api/registry", { registry, data: registryData });
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual({ hash: txHash });
  const serializedTransaction = transactions.at(-1)!;
  expect(parseTransaction(serializedTransaction)).toMatchObject({
    chainId: 31337, to: registry, data: registryData, gas: 1258291n,
  });
  expect(await recoverTransactionAddress({ serializedTransaction })).toBe(relayer);
  expect(calls).not.toContain("eth_sendTransaction");
});

test("registry relay enforces the RollupX transaction gas cap after padding", async () => {
  const previous = gasEstimate;
  try {
    gasEstimate = 13_981_014n;
    const accepted = await post("/api/registry", { registry, data: registryData });
    expect(accepted.status).toBe(200);
    expect(parseTransaction(transactions.at(-1)!).gas).toBe(16_777_216n);

    const before = transactions.length;
    gasEstimate += 1n;
    const rejected = await post("/api/registry", { registry, data: registryData });
    expect(rejected.status).toBe(502);
    expect(transactions.length).toBe(before);
  } finally {
    gasEstimate = previous;
  }
});

test("registry relay rejects arbitrary calls, destinations and transaction overrides", async () => {
  const before = calls.length;
  for (const body of [
    { registry: relayer, data: registryData },
    { registry, data: "0xdeadbeef" },
    { registry, data: `${registryData}00` },
    { registry, data: registryData, from: relayer },
    { registry, data: registryData, value: "0x1" },
    { registry, data: registryData, gas: "0xffffff" },
  ]) expect((await post("/api/registry", body)).status).toBe(400);
  expect(calls.length).toBe(before);
});

test("registry relay refuses a changed chain or a proof rejected by the registry", async () => {
  const before = transactions.length;
  try {
    rpcChainId = "0x1";
    expect((await post("/api/registry", { registry, data: registryData })).status).toBe(502);
    rpcChainId = "0x7a69";
    rejectProof = true;
    expect((await post("/api/registry", { registry, data: registryData })).status).toBe(502);
    expect(transactions.length).toBe(before);
  } finally {
    rpcChainId = "0x7a69";
    rejectProof = false;
  }
});

test("nonlocal mode signs on the configured source chain rather than the execution RPC", async () => {
  const previous = process.env;
  let nonlocal: typeof server | undefined;
  try {
    process.env = { ...saved, APP_PORT: "0", APP_DIST: root, LOCAL_DEMO: "false",
      REGISTRY_ADDRESS: registry, REGISTRY_RELAYER_PRIVATE_KEY: relayKey,
      REGISTRY_CHAIN_ID: "1", ROLLUPX_RPC_URL: backend.url.toString(),
      EXECUTION_RPC_URL: "http://127.0.0.1:1" };
    rpcChainId = "0x1";
    nonlocal = (await import("../server.ts?nonlocal")).server;
    const response = await fetch(new URL("/api/registry", nonlocal!.url), {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ registry, data: registryData }),
    });
    expect(response.status).toBe(200);
    expect(parseTransaction(transactions.at(-1)!)).toMatchObject({ chainId: 1, to: registry });
  } finally {
    process.env = previous;
    rpcChainId = "0x7a69";
    await nonlocal?.stop(true);
  }
});

test("concurrent registry submissions use distinct gas-payer nonces", async () => {
  const before = transactions.length;
  const responses = await Promise.all([0, 1].map(() => post("/api/registry", { registry, data: registryData })));
  expect(responses.map(r => r.status)).toEqual([200, 200]);
  expect(transactions.slice(before).map(tx => parseTransaction(tx).nonce)).toEqual([before, before + 1]);
});

test("missing registry signing key disables submission in nonlocal mode", async () => {
  const previous = process.env;
  let unconfigured: typeof server | undefined;
  try {
    process.env = { ...saved, APP_PORT: "0", APP_DIST: root, LOCAL_DEMO: "false",
      REGISTRY_ADDRESS: registry, REGISTRY_CHAIN_ID: "1", REGISTRY_RELAYER_PRIVATE_KEY: "",
      ROLLUPX_RPC_URL: backend.url.toString() };
    unconfigured = (await import("../server.ts?unconfigured")).server;
    const before = calls.length;
    const response = await fetch(new URL("/api/registry", unconfigured!.url), {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ registry, data: registryData }),
    });
    expect(response.status).toBe(503);
    expect(calls.length).toBe(before);
  } finally {
    process.env = previous;
    await unconfigured?.stop(true);
  }
});
