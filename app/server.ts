import { resolve, sep } from "node:path";
import {
  createPublicClient, createWalletClient, decodeFunctionData, defineChain,
  encodeFunctionData, http, isAddress, parseAbi, type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

// Production static server and fixed RPC routes. Upstream URLs and credentials
// are server-only. Never expose arbitrary Anvil/admin methods through this server.
const env = process.env;
const root = resolve(env.APP_DIST ?? "app/dist");
const local = env.LOCAL_DEMO === "true";
const registryAddress = env.REGISTRY_ADDRESS;
const registryChainId = Number(env.REGISTRY_CHAIN_ID);
// RollupX enforces the EIP-7825 per-transaction gas limit.
const REGISTRY_GAS_CAP = 16_777_216n;
const relayAccount = env.REGISTRY_RELAYER_PRIVATE_KEY
  ? privateKeyToAccount(env.REGISTRY_RELAYER_PRIVATE_KEY as Hex)
  : undefined;
const relayChain = Number.isSafeInteger(registryChainId) && registryChainId > 0 && env.ROLLUPX_RPC_URL
  ? defineChain({
      id: registryChainId, name: "Registry chain",
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [env.ROLLUPX_RPC_URL] } },
    })
  : undefined;
const relay = relayAccount && relayChain && registryAddress && isAddress(registryAddress)
  ? {
      registry: registryAddress,
      public: createPublicClient({ chain: relayChain, transport: http(env.ROLLUPX_RPC_URL, { retryCount: 0 }) }),
      wallet: createWalletClient({ account: relayAccount, chain: relayChain, transport: http(env.ROLLUPX_RPC_URL, { retryCount: 0 }) }),
    }
  : undefined;
// A single server process owns this dedicated gas payer. Serialize nonce selection
// and broadcast so simultaneous registrations cannot replace each other's txs.
let relayQueue: Promise<unknown> = Promise.resolve();
const registryWriteAbi = parseAbi([
  "function setAccount((uint256 authTreeEpoch,uint256 previousTreeEpoch,uint256 authRootsHash,uint256 previousRootsHash,uint256 nonceRootsHash,uint256 registryLeaf,uint256 nonceNullifier,uint256 updateNullifier) entry,bytes proof)",
]);
const chainMethods = new Set([
  "eth_chainId",
  "net_version",
  "web3_clientVersion",
  "eth_blockNumber",
  "eth_getBalance",
  "eth_getCode",
  "eth_getStorageAt",
  "eth_getTransactionCount",
  "eth_call",
  "eth_estimateGas",
  "eth_gasPrice",
  "eth_maxPriorityFeePerGas",
  "eth_feeHistory",
  "eth_getLogs",
  "eth_getBlockByNumber",
  "eth_getBlockByHash",
  "eth_getTransactionByHash",
  "eth_getTransactionReceipt",
  "eth_sendRawTransaction",
]);
const bundlerMethods = new Set([
  "eth_chainId",
  "eth_supportedEntryPoints",
  "eth_sendUserOperation",
  "eth_estimateUserOperationGas",
  "eez_getUserOperationFeeQuote",
  "eth_getUserOperationByHash",
  "eth_getUserOperationReceipt",
]);
const feeMethods = new Set([
  "pimlico_getUserOperationGasPrice",
  "pm_getPaymasterStubData",
  "pm_getPaymasterData",
]);
type Rpc = {
  jsonrpc: string;
  id?: number | string | null;
  method: string;
  params?: unknown;
};
const rpcError = (id: Rpc["id"], code: number, message: string) => ({
  jsonrpc: "2.0",
  id: id ?? null,
  error: { code, message },
});
async function upstream(
  url: string | undefined,
  body: unknown,
  secret?: string,
) {
  if (!url) throw new Error("Unconfigured upstream");
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(secret ? { Authorization: `Bearer ${secret}` } : {}),
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(110_000),
  });
  if (!response.ok) throw new Error("Upstream failed");
  return response.json();
}
async function executionRpc(method: string, params: unknown[] = []) {
  const reply = await upstream(env.EXECUTION_RPC_URL, {
    jsonrpc: "2.0",
    id: 1,
    method,
    params,
  });
  if (reply.error) throw new Error("Execution RPC failed");
  return reply.result;
}
if (local && (await executionRpc("eth_chainId")) !== "0x7a69")
  throw new Error("Local demo requires chain 31337");

export const server = Bun.serve({
  hostname: "127.0.0.1",
  port: Number(env.APP_PORT ?? 3000),
  maxRequestBodySize: 262_144,
  idleTimeout: 120,
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/healthz")
      return Response.json({ status: "ok", mode: local ? "local" : "eez" });
    if (path === "/api/registry") {
      if (!relay)
        return Response.json({ error: "Registry submission is not configured" }, { status: 503 });
      if (request.method === "GET")
        return Response.json({ registry: relay.registry, chainId: registryChainId }, { headers: { "Cache-Control": "no-store" } });
      if (request.method !== "POST")
        return new Response("Method not allowed", { status: 405 });
      let data: `0x${string}`;
      try {
        const body = await request.json();
        if (
          !body || Object.keys(body).sort().join(",") !== "data,registry" ||
          typeof body.registry !== "string" ||
          body.registry.toLowerCase() !== relay.registry.toLowerCase() ||
          typeof body.data !== "string" || !/^0x(?:[0-9a-fA-F]{2})+$/.test(body.data)
        ) throw new Error("Invalid request");
        const decoded = decodeFunctionData({ abi: registryWriteAbi, data: body.data });
        data = encodeFunctionData({ abi: registryWriteAbi, ...decoded });
        if (data.toLowerCase() !== body.data.toLowerCase())
          throw new Error("Noncanonical calldata");
      } catch {
        return Response.json({ error: "Expected a setAccount proof for the configured registry" }, { status: 400 });
      }
      try {
        const submission = relayQueue.then(async () => {
          if ((await relay.public.getChainId()) !== registryChainId ||
              (local && registryChainId !== 31337))
            throw new Error("Registry chain mismatch");
          // Only the configured registry receives calldata and no ETH. Estimation
          // executes its proof checks before the gas payer signs a transaction.
          const transaction = { account: relayAccount!, to: relay.registry, data, value: 0n };
          const estimate = await relay.public.estimateGas(transaction);
          const gas = estimate + estimate / 5n;
          if (estimate <= 0n || gas > REGISTRY_GAS_CAP)
            throw new Error("Registry gas limit exceeded");
          return relay.wallet.sendTransaction({ ...transaction, gas });
        });
        relayQueue = submission.catch(() => undefined);
        const hash = await submission;
        return Response.json({ hash }, { headers: { "Cache-Control": "no-store" } });
      } catch {
        return Response.json({ error: "Registry submission failed. Resolve pending receipts before retrying." }, { status: 502 });
      }
    }
    if (path.startsWith("/rpc/") || path === "/api/faucet") {
      if (request.method === "OPTIONS")
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
          },
        });
      if (request.method !== "POST")
        return new Response("Method not allowed", { status: 405 });
      try {
        const body = await request.json();
        if (path === "/api/faucet") {
          if (!local) return new Response("Not found", { status: 404 });
          if (!/^0x[0-9a-fA-F]{40}$/.test(body?.address ?? ""))
            return new Response("Invalid address", { status: 400 });
          // Top up only; do not overwrite an account's existing larger balance.
          const balance = BigInt(
            await executionRpc("eth_getBalance", [body.address, "latest"]),
          );
          if (balance < 10n ** 19n)
            await executionRpc("anvil_setBalance", [
              body.address,
              "0x8ac7230489e80000",
            ]);
          return Response.json({ funded: true });
        }
        const routes: Record<
          string,
          [string | undefined, Set<string>, string?]
        > = {
          "/rpc/rollup": [env.ROLLUPX_RPC_URL, chainMethods],
          "/rpc/execution": [env.EXECUTION_RPC_URL, chainMethods],
          "/rpc/bundler": [
            env.BUNDLER_PROXY_URL,
            bundlerMethods,
            env.BUNDLER_API_KEY,
          ],
          "/rpc/fees": [env.PIMLICO_URL, feeMethods],
        };
        const route = routes[path];
        if (!route) return new Response("Not found", { status: 404 });
        const calls: Rpc[] = Array.isArray(body) ? body : [body];
        if (
          !calls.length ||
          calls.length > 50 ||
          calls.some(
            (c) => !c || c.jsonrpc !== "2.0" || typeof c.method !== "string",
          )
        )
          return Response.json(rpcError(null, -32600, "Invalid request"), {
            status: 400,
          });
        const replies = await Promise.all(
          calls.map(async (call) => {
            if (!route[1].has(call.method))
              return rpcError(call.id, -32601, "Method not available");
            try {
              if (path === "/rpc/fees" && (local || !env.PIMLICO_URL)) {
                if (call.method !== "pimlico_getUserOperationGasPrice")
                  return rpcError(
                    call.id,
                    -32601,
                    "Gas sponsorship is unavailable. Fund the account to pay gas.",
                  );
                const [price, priorityFee] = await Promise.all([
                  executionRpc("eth_gasPrice"),
                  executionRpc("eth_maxPriorityFeePerGas"),
                ]);
                const gasPrice = BigInt(price);
                const tip = BigInt(priorityFee);
                const fees = {
                  maxFeePerGas: `0x${(2n * gasPrice + tip).toString(16)}`,
                  maxPriorityFeePerGas: `0x${tip.toString(16)}`,
                };
                return {
                  jsonrpc: "2.0",
                  id: call.id,
                  result: { slow: fees, standard: fees, fast: fees },
                };
              }
              return await upstream(route[0], call, route[2]);
            } catch {
              return rpcError(call.id, -32000, "RPC upstream unavailable");
            }
          }),
        );
        return Response.json(Array.isArray(body) ? replies : replies[0], {
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Cache-Control": "no-store",
          },
        });
      } catch {
        return Response.json(
          rpcError(null, -32700, "Invalid request or unavailable local node"),
          { status: 400 },
        );
      }
    }
    if (request.method !== "GET" && request.method !== "HEAD")
      return new Response("Method not allowed", { status: 405 });
    let decoded: string;
    try {
      decoded = decodeURIComponent(path);
    } catch {
      return new Response("Bad path", { status: 400 });
    }
    const filename = resolve(root, "." + decoded);
    if (!filename.startsWith(root + sep) && filename !== root)
      return new Response("Not found", { status: 404 });
    if (decoded.split("/").some((part) => part.startsWith(".")))
      return new Response("Not found", { status: 404 });
    let file = Bun.file(
      filename === root ? resolve(root, "index.html") : filename,
    );
    if (!(await file.exists())) {
      if (
        decoded.startsWith("/assets/") ||
        decoded.startsWith("/circuits/") ||
        decoded.includes(".")
      )
        return new Response("Not found", { status: 404 });
      file = Bun.file(resolve(root, "index.html"));
    }
    return new Response(request.method === "HEAD" ? null : file, {
      headers: {
        "Content-Type": file.type,
        "Cache-Control": path.startsWith("/assets/")
          ? "public, max-age=31536000, immutable"
          : "no-cache",
        "X-Content-Type-Options": "nosniff",
      },
    });
  },
});
console.log(`Keystore app listening on ${server.url}`);
process.on("SIGTERM", async () => {
  await server.stop(false);
  process.exit(0);
});
