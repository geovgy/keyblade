import { expect, test } from "bun:test";
import {
  createPublicClient,
  createTestClient,
  createWalletClient,
  defineChain,
  http,
  parseEventLogs,
  parseEther,
  toHex,
  zeroHash,
  type Abi,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { entryPoint08Address } from "viem/account-abstraction";
import { createAAService } from "../src/lib/aa";
import { Prover } from "../src/lib/prover";
import {
  createIdentity,
  hash,
  type KeystoreLeafRecord,
} from "../src/lib/keystore";
import {
  loadRegistry,
  registryRoot,
  prepareAuthorization,
  prepareRegistryChange,
  registryAbi,
} from "../src/lib/registry";
import { Bundler } from "../../bundler/src/bundler";
import { loadConfig } from "../../bundler/src/config";
import { ViemGateway } from "../../bundler/src/gateway";
import { createHandler } from "../../bundler/src/server";
import { OperationStore } from "../../bundler/src/store";

// Real local verifiers and EntryPoint. This does not test or contact live EEZ.
test("browser-client proofs register a keystore and deploy/transact a counterfactual AccountV08", async () => {
  const reservation = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: () => new Response(),
  });
  const port = reservation.port!;
  await reservation.stop(true);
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
  const rpcUrl = `http://127.0.0.1:${port}`;
  const chain = defineChain({
    id: 31337,
    name: "App local integration",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
  const publicClient = createPublicClient({
    chain,
    transport: http(rpcUrl, { retryCount: 0 }),
    pollingInterval: 20,
  });
  const control = createTestClient({
    mode: "anvil",
    chain,
    transport: http(rpcUrl),
  });
  const key = `0x${"11".repeat(32)}` as Hex;
  const account = privateKeyToAccount(key);
  const wallet = createWalletClient({
    account,
    chain,
    transport: http(rpcUrl),
  });
  let server: ReturnType<typeof Bun.serve> | undefined;
  let pimlico: ReturnType<typeof Bun.serve> | undefined;
  // Optional local repro cache: entries bind both compiled bytecode and complete inputs.
  const cache = process.env.APP_PROOF_CACHE;
  const originalProve = Prover.prototype.prove;
  if (cache)
    Prover.prototype.prove = async function (inputs) {
      await this.init();
      const key = Bun.CryptoHasher.hash(
        "sha256",
        JSON.stringify([this.circuit.bytecode, inputs]),
        "hex",
      );
      const file = Bun.file(`${cache}/${key}.json`);
      if (await file.exists()) {
        const saved = await file.json();
        return {
          proof: new Uint8Array(saved.proof),
          publicInputs: saved.publicInputs,
        };
      }
      const proof = await originalProve.call(this, inputs);
      await Bun.write(
        file,
        JSON.stringify({
          proof: [...proof.proof],
          publicInputs: proof.publicInputs,
        }),
      );
      return proof;
    };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = ((
    input: Parameters<typeof fetch>[0],
    init?: Parameters<typeof fetch>[1],
  ) => {
    if (
      typeof input === "string" &&
      /^\/circuits\/(registry_set|stealth_account_w_role_signature)\.json$/.test(
        input,
      )
    ) {
      const name = input.split("/").pop()!.replace(".json", "");
      return Promise.resolve(
        new Response(
          Bun.file(
            new URL(
              `../public/circuits/${name}.json`,
              import.meta.url,
            ),
          ),
          { headers: { "Content-Type": "application/json" } },
        ),
      );
    }
    return originalFetch(input, init);
  }) as typeof fetch;
  try {
    let ready = false;
    for (let i = 0; i < 100; i++) {
      try {
        await publicClient.getChainId();
        ready = true;
        break;
      } catch {
        await Bun.sleep(50);
      }
    }
    if (!ready) throw new Error("Local Anvil did not start");
    await control.setBalance({
      address: account.address,
      value: parseEther("100"),
    });
    const libraries = new Map<string, Address>();
    async function deploy(
      path: string,
      args: unknown[] = [],
    ): Promise<Address> {
      const artifact = await Bun.file(
        new URL(`../../contracts/out/${path}`, import.meta.url),
      ).json();
      let bytecode = artifact.bytecode.object as string;
      for (const [source, refs] of Object.entries(
        artifact.bytecode.linkReferences ?? {},
      )) {
        for (const [name, positions] of Object.entries(
          refs as Record<string, { start: number; length: number }[]>,
        )) {
          const key = `${source}/${name}`;
          if (!libraries.has(key))
            libraries.set(
              key,
              await deploy(`${source.split("/").pop()}/${name}.json`),
            );
          for (const position of positions) {
            const offset = 2 + position.start * 2;
            bytecode =
              bytecode.slice(0, offset) +
              libraries.get(key)!.slice(2) +
              bytecode.slice(offset + position.length * 2);
          }
        }
      }
      const tx = await wallet.deployContract({
        abi: artifact.abi as Abi,
        bytecode: bytecode as Hex,
        args,
      });
      const receipt = await publicClient.waitForTransactionReceipt({
        hash: tx,
      });
      if (receipt.status !== "success" || !receipt.contractAddress)
        throw new Error(`Deployment failed: ${path}`);
      return receipt.contractAddress;
    }
    const poseidon = await deploy("Poseidon2Yul.sol/Poseidon2Yul_BN254.json");
    const registryVerifier = await deploy(
      "RegistrySetHonkVerifier.sol/HonkVerifier.json",
    );
    const registry = await deploy("AccountRegistry.sol/AccountRegistry.json", [
      poseidon,
      registryVerifier,
    ]);
    const authVerifier = await deploy(
      "AccountSignatureHonkVerifier.sol/HonkVerifier.json",
    );
    const authorization = await deploy(
      "AccountAuthorization.sol/AccountAuthorization.json",
      [registry, authVerifier],
    );
    const runtime = (
      await Bun.file(
        new URL(
          "../../contracts/test/utils/libraries/Static.sol",
          import.meta.url,
        ),
      ).text()
    ).match(/ENTRY_POINT_V08_BYTES\s*=\s*hex"([0-9a-f]+)"/i)?.[1];
    if (!runtime) throw new Error("Missing EntryPoint runtime fixture");
    await control.setCode({
      address: entryPoint08Address,
      bytecode: `0x${runtime}`,
    });
    // The canonical runtime points at an immutable SenderCreator. A code-only
    // EntryPoint fixture must install that dependency for counterfactual deployment.
    const senderCreator = await publicClient.readContract({
      address: entryPoint08Address,
      abi: [
        {
          type: "function",
          name: "senderCreator",
          stateMutability: "view",
          inputs: [],
          outputs: [{ type: "address" }],
        },
      ],
      functionName: "senderCreator",
    });
    const creatorArtifact = await Bun.file(
      new URL(
        "../../contracts/out/SenderCreator.sol/SenderCreator.json",
        import.meta.url,
      ),
    ).json();
    let creatorCode = creatorArtifact.deployedBytecode.object as string;
    for (const positions of Object.values(
      creatorArtifact.deployedBytecode.immutableReferences,
    ) as { start: number; length: number }[][]) {
      for (const { start, length } of positions) {
        const offset = 2 + start * 2;
        creatorCode =
          creatorCode.slice(0, offset) +
          entryPoint08Address.slice(2).padStart(length * 2, "0") +
          creatorCode.slice(offset + length * 2);
      }
    }
    await control.setCode({
      address: senderCreator,
      bytecode: creatorCode as Hex,
    });
    const implementation = await deploy("AccountV08.sol/AccountV08.json", [
      entryPoint08Address,
      registry,
      authorization,
    ]);
    const factory = await deploy("AccountFactory.sol/AccountFactory.json");
    const simulator = await deploy(
      "EEZBundlerSimulation.sol/EEZBundlerSimulation.json",
      [entryPoint08Address],
    );
    const snapshot = await loadRegistry(publicClient, {
      address: registry,
      fromBlock: 0n,
    });
    const identity = createIdentity(
      account.address,
      await account.signMessage({
        message: "Local integration recovery identity v1",
      }),
    );
    const signer = {
      address: account.address,
      isOwner: true,
      ecdsaEnabled: true,
      authProofVkHash: zeroHash,
      permissionHash: zeroHash,
    };
    console.info("Proving initial registry configuration");
    const registration = await prepareRegistryChange({
      snapshot,
      identity,
      signer,
      nonce: 0n,
      signTypedData: (data) => account.signTypedData(data),
    });
    expect(registration.proof.publicInputs).toHaveLength(11);
    const txHash = await wallet.writeContract(registration.write);
    const receipt = await publicClient.waitForTransactionReceipt({
      hash: txHash,
    });
    expect(receipt.status).toBe("success");
    const event = parseEventLogs({
      abi: registryAbi,
      logs: receipt.logs,
      eventName: "AccountSet",
    })[0]!;
    const leaf: KeystoreLeafRecord = {
      keystore: registration.keystore,
      epoch: String(event.args.epoch),
      leafIndex: String(event.args.registryIndex),
      nonce: "0",
      registryLeaf: String(event.args.registryLeaf),
      txHash,
    };
    expect(event.args.nonceNullifier).toBe(registration.entry.nonceNullifier);
    console.info("Registry proof accepted on chain");
    const registered = await loadRegistry(publicClient, {
      address: registry,
      fromBlock: 0n,
    });
    const trees = registered.state.epoch(leaf.epoch);
    const rootsHash = hash([
      leaf.epoch,
      registryRoot(trees.registry),
      trees.nullifiers.root,
    ]);
    const cfg = loadConfig({
      PRIVATE_KEY: key,
      L1_RPC_URL: rpcUrl,
      EEZ_COMPOSER_RPC_URL: rpcUrl,
      CHAIN_ID: "31337",
      ENTRY_POINT: entryPoint08Address,
      SIMULATION_ADDRESS: simulator,
      MAX_VERIFICATION_GAS: "5000000",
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
    pimlico = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: async (request) => {
        const body = (await request.json()) as { id: number; method: string };
        if (body.method !== "pimlico_getUserOperationGasPrice")
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            error: {
              code: -32601,
              message: "Unsupported local Pimlico fixture method",
            },
          });
        const fees = {
          maxFeePerGas: toHex(10_000_000_000n),
          maxPriorityFeePerGas: toHex(2_000_000_000n),
        };
        return Response.json({
          jsonrpc: "2.0",
          id: body.id,
          result: { slow: fees, standard: fees, fast: fees },
        });
      },
    });
    const service = createAAService({
      chain,
      rpcUrl,
      bundlerUrl: server.url.toString(),
      pimlicoUrl: pimlico.url.toString(),
      entryPoint: entryPoint08Address,
      registryProxy: registry,
      sourceChainId: 31337n,
      factory,
      implementation,
      verifier: authorization,
      verificationGasFloor: 5_000_000n,
    });
    const recordFile = cache ? Bun.file(`${cache}/account.json`) : undefined;
    const record =
      recordFile && (await recordFile.exists())
        ? await recordFile.json()
        : await service.createRecord(identity.accountAddress);
    if (recordFile) await Bun.write(recordFile, JSON.stringify(record));
    expect(
      await publicClient.getCode({ address: record.aaAddress }),
    ).toBeUndefined();
    // Fund the counterfactual address. EntryPoint deploys it during the first operation.
    await control.setBalance({
      address: record.aaAddress,
      value: parseEther("1"),
    });
    const target = "0x1234567890123456789012345678901234567890" as Address;
    const stages: string[] = [];
    const prepared = await service.prepare({
      record,
      ownerLeaf: leaf,
      target,
      value: 123n,
      data: "0x",
      rootsHash,
      authorize: async (context) => {
        stages.push(context.stage);
        console.info(`Proving ${context.stage} authorization`);
        const prover = new Prover("stealth_account_w_role_signature");
        try {
          await prover.preload();
          expect(prover.circuit).toHaveProperty("precomputedVerificationKey");
          const signature = await account.signTypedData(context.typedData);
          const proof = await prepareAuthorization({
            snapshot: registered,
            leaf,
            secret: identity.nullifyingSecret,
            blinding: record.blinding,
            digest: context.userOpHash,
            signature,
          }, prover);
          console.info(`${context.stage} authorization proof ready`);
          return {
            proof: toHex(proof.proof),
            isOwner: true,
            rootsHash: BigInt(proof.publicInputs[0]),
            nullifier: proof.publicInputs[2] as Hex,
            permission: "0x",
          };
        } finally { await prover.destroy(); }
      },
    });
    expect(stages).toEqual(["final"]);
    expect(prepared.operation.factory).toBe(factory);
    let persisted = false;
    const operationReceipt = await service.send(prepared, async (saved) => {
      expect(saved.userOpHash).toBe(prepared.userOpHash);
      persisted = true;
    });
    expect(persisted).toBe(true);
    expect(operationReceipt.success).toBe(true);
    expect(
      await publicClient.getCode({ address: record.aaAddress }),
    ).not.toBeUndefined();
    expect(await publicClient.getBalance({ address: target })).toBe(123n);
    expect(operationReceipt.userOpHash).toBe(prepared.userOpHash);
  } finally {
    Prover.prototype.prove = originalProve;
    globalThis.fetch = originalFetch;
    await server?.stop(true);
    await pimlico?.stop(true);
    anvil.kill();
    await anvil.exited;
  }
}, 1_800_000);
