import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { english, generateMnemonic, mnemonicToAccount } from "viem/accounts";
import { deploySandbox } from "./sandbox-contracts";

const root = fileURLToPath(new URL("../", import.meta.url));
const app = join(root, "app");
const bun = process.execPath;
const env = process.env;
const requestedPort = env.SANDBOX_PORT === undefined ? 0 : Number(env.SANDBOX_PORT);
if (!Number.isInteger(requestedPort) || requestedPort < 0 || requestedPort > 65535)
  throw new Error("SANDBOX_PORT must be an integer from 0 to 65535");

const host = "127.0.0.1";
const chainId = 31337;
const verificationGas = "5000000";
const appPort = portReservation(requestedPort);
const scratch = await mkdtemp(join(tmpdir(), "keyblade-sandbox-"));
const artifacts = join(scratch, "contracts");
const dist = join(scratch, "app");
const processes = new Set<ReturnType<typeof Bun.spawn>>();
let cleanup: Promise<void> | undefined;

function start(command: string[], cwd = root, childEnv: NodeJS.ProcessEnv = env) {
  if (cleanup) throw new Error("Sandbox is shutting down");
  const child = Bun.spawn(command, { cwd, env: childEnv, stdout: "inherit", stderr: "inherit" });
  processes.add(child);
  void child.exited.then(() => processes.delete(child));
  return child;
}

async function run(command: string[], cwd = root, childEnv = env) {
  if (await start(command, cwd, childEnv).exited !== 0)
    throw new Error(`${command[0]} ${command[1]} failed`);
}

function stop() {
  return cleanup ??= (async () => {
    const children = [...processes];
    for (const child of children) child.kill("SIGTERM");
    const timer = setTimeout(() => {
      for (const child of processes) child.kill("SIGKILL");
    }, 3_000);
    await Promise.all(children.map(child => child.exited));
    clearTimeout(timer);
    await rm(scratch, { recursive: true, force: true });
  })();
}

process.on("SIGINT", () => { void stop().then(() => process.exit(130)); });
process.on("SIGTERM", () => { void stop().then(() => process.exit(143)); });

function portReservation(port = 0) {
  const reservation = Bun.serve({ hostname: host, port, fetch: () => new Response(null, { status: 503 }) });
  let closing: Promise<void> | undefined;
  return { port: reservation.port!, release: () => closing ??= reservation.stop(true) };
}

async function waitFor(name: string, child: ReturnType<typeof Bun.spawn>, check: () => Promise<boolean>) {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline && child.exitCode === null && child.signalCode === null) {
    if (await check().catch(() => false)) {
      if (child.exitCode === null && child.signalCode === null) return;
      break;
    }
    await Bun.sleep(100);
  }
  throw new Error(`${name} did not start on its sandbox port`);
}

async function rpc(url: string, method: string): Promise<unknown> {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: [] }),
    signal: AbortSignal.timeout(1_000),
  });
  return (await response.json()).result;
}

try {
  console.log("Building sandbox contracts and verifiers…");
  const forgeEnv = Object.fromEntries(Object.entries(env).filter(([key]) => !/^(FOUNDRY_|DAPP_)/.test(key)));
  await run(["forge", "build", "--root", "contracts", "--skip", "test", "--no-lint",
    "--out", artifacts, "--cache-path", join(scratch, "forge-cache")],
    root, { ...forgeEnv, FOUNDRY_PROFILE: "eez" });

  const mnemonic = generateMnemonic(english);
  const deployer = mnemonicToAccount(mnemonic);
  const relay = mnemonicToAccount(mnemonic, { addressIndex: 1 });
  const bundle = mnemonicToAccount(mnemonic, { addressIndex: 2 });
  const relayKey = `0x${Buffer.from(relay.getHdKey().privateKey!).toString("hex")}`;
  const bundlerKey = `0x${Buffer.from(bundle.getHdKey().privateKey!).toString("hex")}`;

  const anvilPort = portReservation();
  const rpcUrl = `http://${host}:${anvilPort.port}`;
  await anvilPort.release();
  const anvil = start(["anvil", "--host", host, "--port", String(anvilPort.port), "--chain-id", String(chainId),
    "--hardfork", "cancun", "--mnemonic", mnemonic, "--silent"]);
  await waitFor("Anvil", anvil, async () => {
    const accounts = await rpc(rpcUrl, "eth_accounts") as string[];
    return accounts[0]?.toLowerCase() === deployer.address.toLowerCase();
  });

  console.log("Deploying contracts to isolated Anvil…");
  const deployment = await deploySandbox(rpcUrl, deployer, artifacts);
  const bundlerPort = portReservation();
  const bundlerUrl = `http://${host}:${bundlerPort.port}`;
  await bundlerPort.release();
  const bundler = start([bun, "--no-env-file", "src/index.ts"], join(root, "bundler"), {
    HOST: host,
    PORT: String(bundlerPort.port),
    CHAIN_ID: String(chainId),
    L1_RPC_URL: rpcUrl,
    EEZ_COMPOSER_RPC_URL: rpcUrl,
    ENTRY_POINT: deployment.entryPoint,
    SIMULATION_ADDRESS: deployment.simulation,
    PRIVATE_KEY: bundlerKey,
    DATA_FILE: join(scratch, "user-operations.json"),
    MAX_VERIFICATION_GAS: verificationGas,
    CONFIRMATION_BLOCKS: "1",
  });
  await waitFor("Bundler", bundler, async () => {
    const entryPoints = await rpc(bundlerUrl, "eth_supportedEntryPoints") as string[];
    return entryPoints[0]?.toLowerCase() === deployment.entryPoint.toLowerCase();
  });

  console.log("Building app with sandbox public configuration…");
  const buildEnv = Object.fromEntries(Object.entries(env).filter(([key]) => !key.startsWith("VITE_")));
  await run([bun, "--no-env-file", "scripts/prepare-circuits.ts"], app, buildEnv);
  await run([bun, "--no-env-file", "run", "vite", "build", "--config", "../scripts/sandbox-vite.config.ts", "--outDir", dist], app, {
    ...buildEnv,
    NODE_ENV: "production",
    VITE_LOCAL_DEMO: "true",
    VITE_ROLLUPX_CHAIN_ID: String(chainId),
    VITE_EXECUTION_CHAIN_ID: String(chainId),
    VITE_ROLLUPX_RPC_URL: "/rpc/rollup",
    VITE_EXECUTION_RPC_URL: "/rpc/execution",
    VITE_REGISTRY_ADDRESS: deployment.registry,
    VITE_AUTHORIZATION_PROXY_ADDRESS: deployment.authorization,
    VITE_FACTORY_ADDRESS: deployment.factory,
    VITE_IMPLEMENTATION_ADDRESS: deployment.implementation,
    VITE_ENTRYPOINT_ADDRESS: deployment.entryPoint,
    VITE_DEPLOYMENT_START_BLOCK: deployment.block,
    VITE_BUNDLER_URL: "/rpc/bundler",
    VITE_PIMLICO_URL: "/rpc/fees",
    VITE_VERIFICATION_GAS_FLOOR: verificationGas,
  });

  const url = `http://localhost:${appPort.port}`;
  await appPort.release();
  const server = start([bun, "--no-env-file", "app/server.ts"], root, {
    APP_PORT: String(appPort.port),
    APP_DIST: dist,
    LOCAL_DEMO: "true",
    EXECUTION_RPC_URL: rpcUrl,
    ROLLUPX_RPC_URL: rpcUrl,
    BUNDLER_PROXY_URL: bundlerUrl,
    REGISTRY_CHAIN_ID: String(chainId),
    REGISTRY_ADDRESS: deployment.registry,
    REGISTRY_RELAYER_PRIVATE_KEY: relayKey,
  });
  await waitFor("App and relay", server, async () => {
    const response = await fetch(`http://${host}:${appPort.port}/api/registry`, { signal: AbortSignal.timeout(1_000) });
    const result = await response.json();
    return response.ok && result.chainId === chainId && result.registry === deployment.registry;
  });
  console.log(`Sandbox ready at ${url} (Ctrl-C to stop and reset)`);
  const opener = process.platform === "darwin" ? Bun.which("open")
    : env.DISPLAY || env.WAYLAND_DISPLAY ? Bun.which("xdg-open") : null;
  if (opener && !process.argv.includes("--no-open")) start([opener, url]);
  const exited = await Promise.race([
    anvil.exited.then(code => `Anvil exited (${code})`),
    bundler.exited.then(code => `Bundler exited (${code})`),
    server.exited.then(code => `App server exited (${code})`),
  ]);
  if (!cleanup) throw new Error(exited);
} finally {
  await appPort.release();
  await stop();
}
