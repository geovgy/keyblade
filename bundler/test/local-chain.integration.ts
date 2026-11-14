import { expect, test } from "bun:test";
import {
  createPublicClient,
  createTestClient,
  createWalletClient,
  encodeAbiParameters,
  encodeFunctionData,
  http,
  parseAbi,
  parseEther,
  parseSignature,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  createBundlerClient,
  entryPoint08Abi,
  entryPoint08Address,
  getUserOperationHash,
} from "viem/account-abstraction";
import { defineChain } from "viem";
import { Bundler } from "../src/bundler.ts";
import { loadConfig } from "../src/config.ts";
import { ViemGateway } from "../src/gateway.ts";
import { createHandler } from "../src/server.ts";
import { OperationStore } from "../src/store.ts";
import type { UserOperation } from "../src/user-operation.ts";

/** Requires Anvil and `FOUNDRY_PROFILE=eez forge build` artifacts; never accesses a public chain. */
test("viem bundler client estimates, submits and retrieves a real v0.8 operation through an ingress proxy", async () => {
  const portReservation = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: () => new Response(),
  });
  const port = portReservation.port!;
  await portReservation.stop(true);
  const anvil = Bun.spawn(
    [
      process.env.ANVIL_BIN ?? "anvil",
      "--port",
      String(port),
      "--chain-id",
      "31337",
      "--silent",
    ],
    { stdout: "ignore", stderr: "pipe" },
  );
  const url = `http://127.0.0.1:${port}`;
  const chain = defineChain({
    id: 31337,
    name: "Local integration",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [url] } },
  });
  const source = createPublicClient({
    chain,
    transport: http(url, { retryCount: 0 }),
    pollingInterval: 20,
  });
  let ingress: ReturnType<typeof Bun.serve> | undefined;
  let server: ReturnType<typeof Bun.serve> | undefined;
  try {
    let ready = false;
    for (let i = 0; i < 100; i++) {
      try {
        await source.getChainId();
        ready = true;
        break;
      } catch {
        await Bun.sleep(50);
      }
    }
    if (!ready) throw new Error("Local Anvil did not start");
    const key = `0x${"11".repeat(32)}` as Hex;
    const owner = privateKeyToAccount(key);
    const wallet = createWalletClient({
      account: owner,
      chain,
      transport: http(url),
    });
    const control = createTestClient({
      mode: "anvil",
      chain,
      transport: http(url),
    });
    await control.setBalance({
      address: owner.address,
      value: parseEther("100"),
    });
    const artifact = async (name: string) => {
      const path = new URL(`../../contracts/out/${name}`, import.meta.url);
      return JSON.parse(await Bun.file(path).text());
    };
    const deploy = async (
      name: string,
      abi: ReturnType<typeof parseAbi>,
      args: readonly unknown[] = [],
    ) => {
      const built = await artifact(name);
      const tx = await wallet.deployContract({
        abi,
        bytecode: built.bytecode.object as Hex,
        args,
      });
      const receipt = await source.waitForTransactionReceipt({ hash: tx });
      if (!receipt.contractAddress) throw new Error("Local deployment failed");
      return receipt.contractAddress;
    };
    const staticFixture = await Bun.file(
      new URL("../../contracts/test/utils/libraries/Static.sol", import.meta.url),
    ).text();
    const v08Runtime = staticFixture.match(
      /ENTRY_POINT_V08_BYTES\s*=\s*hex"([0-9a-f]+)"/i,
    )?.[1];
    if (!v08Runtime) throw new Error("EntryPoint v0.8 runtime fixture is missing");
    const ep = entryPoint08Address;
    await control.setCode({ address: ep, bytecode: `0x${v08Runtime}` });
    const helper = await deploy(
      "EEZBundlerSimulation.sol/EEZBundlerSimulation.json",
      parseAbi(["constructor(address)"]),
      [ep],
    );
    const accountAbi = parseAbi([
      "constructor(address,address)",
      "function run()",
      "function writes() view returns (uint256)",
    ]);
    const sender = await deploy(
      "EEZBundlerSimulation.t.sol/SimulationAccount.json",
      accountAbi,
      [ep, owner.address],
    );
    const deposit = await wallet.writeContract({
      address: ep,
      abi: entryPoint08Abi,
      functionName: "depositTo",
      args: [sender],
      value: parseEther("1"),
    });
    await source.waitForTransactionReceipt({ hash: deposit });
    const methods: string[] = [];
    ingress = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (request) => {
        const body = await request.text();
        methods.push(JSON.parse(body).method);
        return fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body,
        });
      },
    });
    const cfg = loadConfig({
      PRIVATE_KEY: key,
      L1_RPC_URL: url,
      EEZ_COMPOSER_RPC_URL: ingress.url.toString(),
      CHAIN_ID: "31337",
      ENTRY_POINT: ep,
      SIMULATION_ADDRESS: helper,
    });
    const bundler = new Bundler(
      cfg,
      new ViemGateway(cfg),
      new OperationStore(),
    );
    await bundler.initialize();
    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: createHandler(cfg, (method, params) =>
        bundler.dispatch(method, params),
      ),
    });
    const client = createBundlerClient({
      chain,
      transport: http(server.url.toString(), { retryCount: 0 }),
      pollingInterval: 20,
    });
    const initial: UserOperation = {
      sender,
      nonce: 0n,
      callData: encodeFunctionData({ abi: accountAbi, functionName: "run" }),
      signature: `0x${"00".repeat(96)}`,
      callGasLimit: 100_000n,
      verificationGasLimit: 300_000n,
      preVerificationGas: 100_000n,
      maxFeePerGas: 10_000_000_000n,
      maxPriorityFeePerGas: 2_000_000_000n,
    };
    const estimated = await client.estimateUserOperationGas({
      ...initial,
      maxFeePerGas: 0n,
      maxPriorityFeePerGas: 0n,
      entryPointAddress: ep,
    });
    expect(
      await source.readContract({
        address: sender,
        abi: accountAbi,
        functionName: "writes",
      }),
    ).toBe(0n);
    const op = { ...initial, ...estimated };
    const hash = getUserOperationHash({
      userOperation: op,
      chainId: 31337,
      entryPointAddress: ep,
      entryPointVersion: "0.8",
    });
    const signature = parseSignature(await owner.sign({ hash }));
    op.signature = encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }, { type: "uint8" }],
      [signature.r, signature.s, Number(signature.v)],
    );
    const submitted = await client.sendUserOperation({
      ...op,
      entryPointAddress: ep,
    });
    expect(submitted).toBe(hash);
    const result = await client.waitForUserOperationReceipt({
      hash,
      timeout: 10_000,
    });
    expect(result.success).toBe(true);
    expect(result.receipt.to?.toLowerCase()).toBe(ep.toLowerCase());
    expect(result.actualGasUsed).toBeGreaterThan(0n);
    const included = await client.getUserOperation({ hash });
    expect(included.userOperation.sender.toLowerCase()).toBe(
      sender.toLowerCase(),
    );
    expect(included.userOperation.nonce).toBe(0n);
    expect(
      await source.readContract({
        address: sender,
        abi: accountAbi,
        functionName: "writes",
      }),
    ).toBe(2n);
    expect(methods).toContain("eth_estimateGas");
    expect(methods).toContain("eth_sendRawTransaction");
    expect(methods).not.toContain("eth_call");
    expect(methods).not.toContain("eth_getTransactionReceipt");
    const bad = { ...op, nonce: 1n, signature: `0x${"00".repeat(96)}` as Hex };
    await expect(
      client.sendUserOperation({ ...bad, entryPointAddress: ep }),
    ).rejects.toThrow("AA24");
  } finally {
    await server?.stop(true);
    await ingress?.stop(true);
    anvil.kill();
    await anvil.exited;
  }
}, 60_000);
