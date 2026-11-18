import { mkdir, open, rename, unlink } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import {
  createPublicClient, encodeFunctionData, formatEther, getAddress, http, isAddress,
  isHex, type Address,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  assertFactoryCode, deploymentPlan, managerAbi, quotedDeployment, rollupFactory, submitDeployment,
  type FoundryRun, type PendingDeployment, type UnsignedDeployment,
} from "./composer-deployment";

// No keys are read and no transactions are signed in the default dry run.
// All writes, including proxy creation, go exclusively to the L1 composer.
async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--help")) {
    console.log("bun contracts/script/deploy/DeployRollupXViaComposer.ts --sender <address> [--broadcast]");
    console.log("Requires SALT, ROLLUPX_RPC_URL, ROLLUPX_CHAIN_ID, ROLLUPX_PROTOCOL_ID, MAINNET_RPC_URL, EEZ_MAINNET_MANAGER, EEZ_COMPOSER_RPC_URL.");
    console.log("Broadcast additionally requires DEPLOYER_PRIVATE_KEY. Default: plan and read-only preflight only.");
    return;
  }
  const broadcast = args.includes("--broadcast");
  let senderArg: string | undefined;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--sender") senderArg = args[++i];
    else if (args[i] !== "--broadcast") throw new Error(`Unknown argument: ${args[i]}`);
  }
  const required = (key: string) => {
    const value = process.env[key]?.trim();
    if (!value) throw new Error(`${key} is required`);
    return value;
  };
  const endpoint = (key: string) => {
    const value = required(key);
    if (!["http:", "https:"].includes(new URL(value).protocol)) throw new Error(`${key} must use HTTP(S)`);
    return value;
  };
  const positive = (key: string, fallback?: string) => {
    const value = process.env[key] ?? fallback ?? required(key);
    if (!/^\d+$/.test(value) || BigInt(value) <= 0n) throw new Error(`${key} must be positive`);
    return BigInt(value);
  };
  const rollupId = positive("ROLLUPX_PROTOCOL_ID");
  const rollupChain = Number(positive("ROLLUPX_CHAIN_ID"));
  if (rollupId >= 1n << 64n || !Number.isSafeInteger(rollupChain) || rollupChain === 1)
    throw new Error("Invalid RollupX protocol ID or chain ID");
  const salt = required("SALT");
  if (!isHex(salt) || salt.length !== 66) throw new Error("SALT must be 32 bytes");
  const manager = required("EEZ_MAINNET_MANAGER");
  if (!isAddress(manager) || /^0x0{40}$/i.test(manager)) throw new Error("Invalid EEZ_MAINNET_MANAGER");
  const account = broadcast ? privateKeyToAccount(required("DEPLOYER_PRIVATE_KEY") as `0x${string}`) : undefined;
  const sender = senderArg ?? process.env.DEPLOYER_ADDRESS ?? account?.address;
  if (!sender || !isAddress(sender)) throw new Error("Provide --sender <public deployer address> for a dry run");
  const from = getAddress(sender);
  if (account && account.address !== from) throw new Error("Sender does not match deployment key");
  const maxFee = positive("MAX_COMPOSER_TX_FEE_WEI", "10000000000000000");
  const l1Url = endpoint("MAINNET_RPC_URL");
  const l2Url = endpoint("ROLLUPX_RPC_URL");
  const composerUrl = endpoint("EEZ_COMPOSER_RPC_URL");
  const l1 = createPublicClient({ transport: http(l1Url, { retryCount: 0, timeout: 180_000 }) });
  const l2 = createPublicClient({ transport: http(l2Url, { retryCount: 0, timeout: 180_000 }) });
  const composer = createPublicClient({ transport: http(composerUrl, { retryCount: 0, timeout: 180_000 }) });
  const [l1Chain, l2Chain, ingressChain, managerCode, factoryCode] = await Promise.all([
    l1.getChainId(), l2.getChainId(), composer.getChainId(),
    l1.getCode({ address: manager }), l2.getCode({ address: rollupFactory }),
  ]);
  if (l1Chain !== 1 || ingressChain !== 1 || l2Chain !== rollupChain)
    throw new Error("RPC chain mismatch; both L1 RPCs must serve Ethereum mainnet");
  if (!managerCode || managerCode === "0x") throw new Error("Missing EEZ mainnet manager");
  assertFactoryCode(factoryCode);
  const proxy = await l1.readContract({
    address: manager, abi: managerAbi, functionName: "computeCrossChainProxyAddress", args: [rollupFactory, rollupId],
  });
  const root = resolve(import.meta.dir, "../..");
  const statePath = resolve(process.env.EEZ_DEPLOYMENT_STATE ??
    `${root}/broadcast/DeployEEZ.s.sol/1/rollupx-composer-${rollupChain}-${from}.json`);
  const identity = { from, manager, proxy, rollupChain, rollupId: String(rollupId), salt };
  let state: { identity: typeof identity; targets?: Record<string, Address>; pending?: PendingDeployment; completed: `0x${string}`[] } = { identity, completed: [] };
  const save = async () => {
    await mkdir(dirname(statePath), { recursive: true });
    const temp = `${statePath}.${process.pid}.tmp`;
    await Bun.write(temp, JSON.stringify(state, null, 2), { mode: 0o600 });
    await rename(temp, statePath);
  };
  const confirm = async (pending: PendingDeployment) => {
    console.log(`Waiting for mainnet receipt ${pending.hash}`);
    const receipt = await l1.waitForTransactionReceipt({ hash: pending.hash, confirmations: 2, timeout: 180_000 });
    if (receipt.status !== "success") throw new Error(`Deployment transaction reverted: ${pending.hash}`);
    const client = pending.remote ? l2 : l1;
    const code = await client.getCode({ address: pending.expected });
    if (!code || code === "0x") throw new Error(`Receipt succeeded but destination code is missing at ${pending.expected}; keep the journal and reconcile settlement`);
    state.completed.push(pending.hash);
    delete state.pending;
    await save();
  };
  let lock: Awaited<ReturnType<typeof open>> | undefined;
  try {
    if (broadcast) {
      await mkdir(dirname(statePath), { recursive: true });
      lock = await open(`${statePath}.lock`, "wx", 0o600);
      await lock.writeFile(JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }));
      if (await Bun.file(statePath).exists()) {
        state = await Bun.file(statePath).json();
        if (JSON.stringify(state.identity) !== JSON.stringify(identity))
          throw new Error("Deployment journal belongs to a different deployment; use a different EEZ_DEPLOYMENT_STATE");
        if (state.pending) await confirm(state.pending);
      }
    }
    console.log("Preparing the RollupX CREATE2 plan with Forge; broadcasting is disabled for this planning step.");
    const forge = Bun.spawn([
      process.env.FORGE_BIN ?? "forge", "script", "--root", root,
      `${root}/script/deploy/DeployEEZ.s.sol:DeployEEZ`, "--sig", "runRollupX()",
      "--rpc-url", l2Url, "--sender", from, "--non-interactive",
    ], { env: { ...process.env, FOUNDRY_PROFILE: "eez" }, stdout: "pipe", stderr: "pipe" });
    const [out, err, exit] = await Promise.all([
      new Response(forge.stdout).text(), new Response(forge.stderr).text(), forge.exited,
    ]);
    if (exit !== 0) throw new Error(`Forge planning failed. ${err.slice(-2000)} ${out.slice(-2000)}`);
    const run: FoundryRun = await Bun.file(`${root}/broadcast/DeployEEZ.s.sol/${rollupChain}/dry-run/runRollupX-latest.json`).json();
    const plan = deploymentPlan(run, rollupChain);
    const targets: Record<string, Address> = {};
    for (const key of ["registry", "authorization"]) {
      const address = run.returns?.[key]?.value;
      if (!address || !isAddress(address)) throw new Error(`Forge did not return a valid ${key} address`);
      targets[key] = getAddress(address);
    }
    if (state.targets && JSON.stringify(state.targets) !== JSON.stringify(targets))
      throw new Error("Deployment artifacts changed since the saved plan; resolve the existing deployment before using a new journal");
    state.targets = targets;
    console.log(`Factory proxy on mainnet: ${proxy}`);
    for (const [key, value] of Object.entries(run.returns ?? {})) console.log(`${key}: ${value.value}`);
    console.log(`${plan.length} CREATE2 calls, including linked libraries. Direct and composer routes produce the same RollupX addresses.`);
    for (const item of plan) console.log(`  ${item.name}: ${item.address}`);
    if (plan.length === 0) return;

    const send = async (tx: UnsignedDeployment, expected: Address, remote: boolean) => {
      if (!account) throw new Error("Broadcast key is not configured");
      await submitDeployment(tx, expected, remote, maxFee, {
        nonce: () => l1.getTransactionCount({ address: from, blockTag: "pending" }),
        balance: () => l1.getBalance({ address: from }),
        sign: tx => account.signTransaction(tx),
        save: async pending => {
          state.pending = pending;
          await save();
          console.log(`Submitting ${pending.hash} through the L1 composer`);
        },
        broadcast: raw => composer.sendRawTransaction({ serializedTransaction: raw }),
        confirm,
      });
    };

    const proxyCode = await l1.getCode({ address: proxy });
    if (!proxyCode || proxyCode === "0x") {
      const data = encodeFunctionData({ abi: managerAbi, functionName: "getOrCreateCrossChainProxy", args: [rollupFactory, rollupId] });
      const [gas, fees, nonce] = await Promise.all([
        l1.estimateGas({ account: from, to: manager, data }), l1.estimateFeesPerGas(),
        l1.getTransactionCount({ address: from, blockTag: "pending" }),
      ]);
      const tx: UnsignedDeployment = { chainId: 1, type: "eip1559", to: manager, data, value: 0n,
        gas: gas * 130n / 100n, nonce, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas };
      console.log(`Proxy creation maximum fee: ${formatEther(tx.gas * tx.maxFeePerGas)} ETH`);
      if (!broadcast) {
        console.log("DRY RUN: the factory proxy does not exist yet. Remote fee quotes require that proxy on mainnet; no remote deployment was simulated or sent.");
        console.log("--broadcast creates the proxy first, then quotes and deploys each destination through it, paying only mainnet ETH.");
        return;
      }
      await send(tx, proxy, false);
    }

    for (const item of plan) {
      const code = await l2.getCode({ address: item.address });
      if (code && code !== "0x") continue;
      const tx = await quotedDeployment(
        (method, params) => composer.request({ method, params } as never), from, proxy, item.data, maxFee,
      );
      console.log(`${item.name}: quoted maximum ${formatEther(tx.gas * tx.maxFeePerGas)} ETH`);
      if (!broadcast) {
        console.log("DRY RUN: first pending remote deployment quoted successfully. Later quotes need earlier contracts deployed; no total cross-chain fee estimate is claimed.");
        return;
      }
      await send(tx, item.address, true);
    }
    console.log("RollupX deployment completed. Use the registry/authorization addresses above with DeployEEZ.runMainnet().");
  } finally {
    if (lock) { await lock.close(); await unlink(`${statePath}.lock`); }
  }
}

if (import.meta.main) main().catch(error => {
  console.error(error instanceof Error ? error.message : "Deployment failed");
  process.exitCode = 1;
});
