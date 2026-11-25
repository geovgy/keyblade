import { mkdir, open, readFile, rename } from "node:fs/promises";
import { dirname } from "node:path";
import type { Address, Hash, Hex } from "viem";

export interface OperationRecord {
  userOpHash: Hash;
  userOperation: Record<string, unknown>;
  entryPoint: Address;
  transactionHash: Hash;
  transactionNonce: number;
  rawTransaction: Hex;
  status: "prepared" | "submitted" | "included" | "failed" | "rejected";
  createdAt: string;
  inclusionBlockNumber?: Hex;
  inclusionBlockHash?: Hash;
}

/** One process owns this file. Persist signed bytes before any network submission. */
export class OperationStore {
  readonly records = new Map<string, OperationRecord>();
  private writes: Promise<void> = Promise.resolve();

  constructor(readonly file?: string) {}

  async load(chainId: number, entryPoint: Address, bundler: Address) {
    if (!this.file) return;
    try {
      const saved = JSON.parse(await readFile(this.file, "utf8"));
      if (
        saved.version !== 1 ||
        saved.chainId !== chainId ||
        saved.entryPoint?.toLowerCase() !== entryPoint.toLowerCase() ||
        saved.bundler?.toLowerCase() !== bundler.toLowerCase() ||
        !Array.isArray(saved.operations)
      ) {
        throw new Error(
          "DATA_FILE belongs to a different chain, EntryPoint, bundler, or schema",
        );
      }
      for (const record of saved.operations) {
        if (
          !record ||
          typeof record.userOpHash !== "string" ||
          typeof record.rawTransaction !== "string" ||
          !Number.isSafeInteger(record.transactionNonce) ||
          record.transactionNonce < 0 ||
          !["prepared", "submitted", "included", "failed", "rejected"].includes(
            record.status,
          )
        ) {
          throw new Error("Invalid submission record in DATA_FILE");
        }
        this.records.set(record.userOpHash.toLowerCase(), record);
      }
    } catch (error) {
      if (!(
        error instanceof Error &&
        "code" in error &&
        error.code === "ENOENT"
      ))
        throw error;
    }
  }

  get(hash: Hash) {
    return this.records.get(hash.toLowerCase());
  }
  set(record: OperationRecord) {
    this.records.set(record.userOpHash.toLowerCase(), record);
  }

  async save(chainId: number, entryPoint: Address, bundler: Address) {
    if (!this.file) return;
    const file = this.file;
    const json = JSON.stringify(
      {
        version: 1,
        chainId,
        entryPoint,
        bundler,
        operations: [...this.records.values()],
      },
      null,
      2,
    );
    const write = this.writes.then(async () => {
      await mkdir(dirname(file), { recursive: true, mode: 0o700 });
      const temporary = `${file}.tmp`;
      const handle = await open(temporary, "w", 0o600);
      try {
        await handle.writeFile(json + "\n");
        await handle.sync();
      } finally {
        await handle.close();
      }
      await rename(temporary, file);
      const directory = await open(dirname(file), "r");
      try {
        await directory.sync();
      } finally {
        await directory.close();
      }
    });
    this.writes = write.catch(() => {});
    await write;
  }
}
