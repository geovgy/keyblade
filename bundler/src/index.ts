import { mkdir, open, unlink } from "node:fs/promises";
import { dirname } from "node:path";
import { Bundler } from "./bundler.ts";
import { loadConfig } from "./config.ts";
import { ViemGateway } from "./gateway.ts";
import { createHandler } from "./server.ts";
import { OperationStore } from "./store.ts";

async function main() {
  const config = loadConfig();
  await mkdir(dirname(config.dataFile), { recursive: true, mode: 0o700 });
  const lockFile = `${config.dataFile}.lock`;
  // A dedicated EOA and one process per data file prevent competing nonce allocation.
  let lock;
  try {
    lock = await open(lockFile, "wx", 0o600);
  } catch {
    throw new Error(
      "DATA_FILE is already locked. Stop the other bundler or remove its stale .lock file before restarting.",
    );
  }
  await lock.writeFile(`${process.pid}\n`);
  const cleanup = async () => {
    await lock.close();
    await unlink(lockFile).catch(() => {});
  };
  try {
    const gateway = new ViemGateway(config);
    const bundler = new Bundler(
      config,
      gateway,
      new OperationStore(config.dataFile),
    );
    await bundler.initialize();
    const server = Bun.serve({
      hostname: config.hostname,
      port: config.port,
      maxRequestBodySize: config.maxRequestBytes,
      idleTimeout: 120,
      fetch: createHandler(config, (method, params) =>
        bundler.dispatch(method, params),
      ),
    });
    let recovering = false;
    const recovery = setInterval(async () => {
      if (recovering) return;
      recovering = true;
      try {
        await bundler.recoverPending();
      } catch {
        console.error(
          "Pending EEZ submission recovery is waiting for the composer; signed transactions remain saved",
        );
      } finally {
        recovering = false;
      }
    }, config.resubmitIntervalMs);
    console.log(
      `EEZ bundler listening at ${server.url} (chain ${config.chainId}, EOA ${gateway.address})`,
    );
    let stopping = false;
    const stop = async () => {
      if (stopping) return;
      stopping = true;
      clearInterval(recovery);
      await server.stop(false);
      await bundler.drain();
      await cleanup();
      process.exit(0);
    };
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
  } catch (error) {
    await cleanup();
    throw error;
  }
}

main().catch((error: unknown) => {
  // Provider errors can include credentialed RPC URLs. Do not dump viem exceptions or configuration.
  console.error(
    error instanceof Error && error.name === "Error"
      ? error.message
      : "Bundler startup failed; check chain RPCs and deployed configuration",
  );
  process.exitCode = 1;
});
